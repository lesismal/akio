//! The receive side of a connection: unprotecting packets, frames, acknowledgments, loss
//! detection and probe timeouts (RFC 9002), key updates, migration, Retry.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::super::bbr::RateSample;
use super::super::cid::{ConnectionId, LOCAL_CID_LEN};
use super::super::coding::Reader;
use super::super::crypto::{TAG_LEN, initial_keys};
use super::super::frame::{self, AckRanges, Frame, TransportError, code};
use super::super::packet::{
    HeaderError, PacketType, decode_pn, parse_header, supported, unprotect_header,
};
use super::super::recovery::{GRANULARITY, PACKET_THRESHOLD, PERSISTENT_CONGESTION_THRESHOLD, Rtt};
use super::*;
use crate::bytes::{PktBuf, pool};
use crate::types::ConnectionError;

/// The owned parts of a packet header.
struct Pkt {
    ty: PacketType,
    version: u32,
    dcid: ConnectionId,
    scid: ConnectionId,
    token: Vec<u8>,
    pn_offset: usize,
    len: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyUse {
    Current,
    Prev,
    Next,
}

enum VersionUse {
    Ours,
    /// A compatible version the server switched to: try it.
    Switch,
    Drop,
}

enum Outcome {
    Processed,
    /// Could not be decrypted (yet).
    Undecryptable,
}

impl Connection {
    /// Handles a received UDP datagram (possibly several coalesced packets).
    #[cfg_attr(not(any(test, feature = "fuzzing")), allow(dead_code))]
    pub fn handle_datagram(&mut self, now: Instant, from: SocketAddr, data: Vec<u8>) {
        self.handle_shared(now, from, Arc::new(data));
    }

    /// [`Connection::handle_datagram`] on a buffer from [`crate::bytes::pool`] (or any buffer
    /// not shared yet), which goes back to the pool afterwards.
    pub fn handle_shared(&mut self, now: Instant, from: SocketAddr, data: Arc<Vec<u8>>) {
        self.handle_shared_ecn(now, from, 0, data.into());
    }

    /// [`Connection::handle_shared`] for a datagram that arrived with ECN codepoint `ecn`, in
    /// a pooled buffer or in its own range of the UDP receive slab (decrypted in place there).
    pub fn handle_shared_ecn(&mut self, now: Instant, from: SocketAddr, ecn: u8, data: PktBuf) {
        if matches!(self.state, State::Drained) {
            return;
        }
        self.stats.udp_rx.datagrams += 1;
        self.stats.udp_rx.bytes += data.len() as u64;
        self.stats.udp_rx.ios += 1;
        if from == self.path.remote {
            self.path.recv_bytes += data.len() as u64;
        } else {
            if !self.path_resp_credit.contains_key(&from)
                && self.path_resp_credit.len() >= MAX_PATH_RESPONSE_CREDITS
            {
                if let Some(k) = self.path_resp_credit.keys().next().copied() {
                    self.path_resp_credit.remove(&k);
                }
            }
            let c = self.path_resp_credit.entry(from).or_insert(0);
            *c = c.saturating_add(data.len() as u64 * 3);
        }
        self.rx_ecn = ecn;
        self.datagram(now, from, data, true);
        self.replay_buffered(now);
    }

    /// Handles again the packets kept for keys that have now arrived.
    pub(crate) fn replay_buffered(&mut self, now: Instant) {
        let mut rounds = 0;
        while self.replay && rounds < 4 {
            rounds += 1;
            self.replay = false;
            for (f, e, d) in std::mem::take(&mut self.buffered) {
                self.rx_ecn = e;
                self.datagram(now, f, d, false);
            }
        }
    }

    fn datagram(&mut self, now: Instant, from: SocketAddr, data: PktBuf, fresh: bool) {
        self.rx_late = !fresh;
        let total = data.len();
        let mut off = 0;
        let mut first_dcid: Option<ConnectionId> = None;
        let mut any = false;
        let mut data = Some(data);
        while off < total {
            let buf = data.as_ref().map_or(&[][..], |d| &d[off..]);
            let h = match parse_header(buf, LOCAL_CID_LEN) {
                Ok(h) => Pkt {
                    ty: h.ty,
                    version: h.version,
                    dcid: h.dcid,
                    scid: h.scid,
                    token: if matches!(h.ty, PacketType::Retry | PacketType::VersionNegotiation) {
                        h.token.to_vec()
                    } else {
                        Vec::new()
                    },
                    pn_offset: h.pn_offset,
                    len: h.len,
                },
                Err(HeaderError::Invalid | HeaderError::UnsupportedVersion { .. }) => break,
            };
            // Long headers of another version than ours are not for us (a client's late Initial
            // after it started over, say), except around a compatible version switch.
            let mut switched = false;
            if h.ty.is_long() && h.ty != PacketType::VersionNegotiation {
                match self.version_use(&h) {
                    VersionUse::Ours => {}
                    VersionUse::Switch => {
                        self.switch_version(h.version);
                        switched = true;
                    }
                    VersionUse::Drop => break,
                }
            }
            // Coalesced packets must all be for this connection ID (RFC 9000 section 12.2).
            match first_dcid {
                None => first_dcid = Some(h.dcid),
                Some(d) if d != h.dcid => break,
                _ => {}
            }
            let mut pkt = if off == 0 && h.len == total {
                data.take().unwrap_or_default()
            } else {
                PktBuf::Vec(pool::copy(&buf[..h.len]))
            };
            off += h.len;
            let outcome = self.packet(now, from, &mut pkt, &h, total);
            if switched && matches!(outcome, Outcome::Undecryptable) {
                self.unswitch_version();
            }
            pkt.recycle();
            if let Outcome::Processed = outcome {
                any = true;
            }
            if matches!(self.state, State::Drained) {
                return;
            }
        }
        // A datagram moved whole into one packet was checked for a stateless reset there.
        if let Some(d) = data {
            if !any && fresh && self.is_stateless_reset(&d) {
                self.drain_now(ConnectionError::Reset);
            }
            d.recycle();
        }
    }

    fn space_of(ty: PacketType) -> Option<SpaceId> {
        match ty {
            PacketType::Initial => Some(SpaceId::Initial),
            PacketType::Handshake => Some(SpaceId::Handshake),
            // 0-RTT and 1-RTT share the application data space.
            PacketType::Short | PacketType::ZeroRtt => Some(SpaceId::Data),
            _ => None,
        }
    }

    /// What to do with a long-header packet in version `h.version` (RFC 9368 section 2.3,
    /// RFC 9369 section 4.1).
    fn version_use(&self, h: &Pkt) -> VersionUse {
        let zero_version = self.orig_version.unwrap_or(self.version);
        match (self.side, h.ty) {
            // 0-RTT stays in the client's first version.
            (_, PacketType::ZeroRtt) if h.version == zero_version => VersionUse::Ours,
            (_, PacketType::ZeroRtt) => VersionUse::Drop,
            _ if h.version == self.version => VersionUse::Ours,
            // A server reads the client's Initials of the first version after switching.
            (Side::Server, PacketType::Initial) if self.orig_version == Some(h.version) => {
                VersionUse::Ours
            }
            // A client follows a server's compatible switch, once, before it has the server's
            // ServerHello (later, a re-encrypted Initial could only stall the handshake).
            (Side::Client, PacketType::Initial)
                if self.orig_version.is_none()
                    && self.is_handshaking()
                    && !self.spaces[0].discarded
                    && self.spaces[1].keys.is_none()
                    && self.pending_hs_keys.0.is_none()
                    && self.pending_hs_keys.1.is_none()
                    && supported(h.version)
                    && self.cfg.versions.contains(&h.version) =>
            {
                VersionUse::Switch
            }
            _ => VersionUse::Drop,
        }
    }

    fn packet(
        &mut self,
        now: Instant,
        from: SocketAddr,
        pkt: &mut PktBuf,
        h: &Pkt,
        dgram_len: usize,
    ) -> Outcome {
        // A client's Initial in its first version, after a server switched: its keys.
        let orig = h.ty == PacketType::Initial && h.version != self.version;
        if orig {
            std::mem::swap(&mut self.spaces[0].keys, &mut self.orig_initial);
        }
        let o = self.packet_in(now, from, pkt, h, dgram_len);
        if orig {
            std::mem::swap(&mut self.spaces[0].keys, &mut self.orig_initial);
        }
        o
    }

    fn packet_in(
        &mut self,
        now: Instant,
        from: SocketAddr,
        pkt: &mut PktBuf,
        h: &Pkt,
        dgram_len: usize,
    ) -> Outcome {
        match h.ty {
            PacketType::VersionNegotiation => {
                self.on_version_negotiation(now, &h.token, &h.scid);
                return Outcome::Processed;
            }
            PacketType::Retry => {
                self.on_retry(now, &pkt[..], h);
                return Outcome::Processed;
            }
            // Only servers read 0-RTT packets.
            PacketType::ZeroRtt if self.side == Side::Client => return Outcome::Undecryptable,
            _ => {}
        }
        let zero = h.ty == PacketType::ZeroRtt;
        let Some(sid) = Connection::space_of(h.ty) else {
            return Outcome::Undecryptable;
        };
        if self.spaces[sid as usize].discarded {
            return Outcome::Undecryptable;
        }
        if matches!(self.state, State::Draining { .. }) {
            return Outcome::Processed;
        }
        let have_keys = match sid {
            SpaceId::Data if zero => self.zero_rtt.is_some(),
            SpaceId::Data => self.one_rtt.is_some() && self.one_rtt_read,
            s => self.spaces[s as usize].keys.is_some(),
        };
        if !have_keys && zero && (self.spaces[1].keys.is_some() || self.tls_done) {
            // The ClientHello was processed: 0-RTT was rejected, or is over.
            return Outcome::Undecryptable;
        }
        if !have_keys {
            if self.buffered.len() < MAX_BUFFERED_PACKETS && !self.is_closed() {
                // Kept whole until the keys arrive (`pkt` is not used again).
                self.buffered.push((from, self.rx_ecn, std::mem::take(pkt)));
            }
            return Outcome::Undecryptable;
        }
        // Header protection.
        let unprot = {
            let hk = match sid {
                SpaceId::Data if zero => self.zero_rtt.as_ref().map(|k| &k.header),
                SpaceId::Data => self.one_rtt.as_ref().map(|k| &k.remote_hp),
                s => self.spaces[s as usize]
                    .keys
                    .as_ref()
                    .map(|k| &k.remote.header),
            };
            let Some(hk) = hk else {
                return Outcome::Undecryptable;
            };
            // Unshared (fresh from the pool, or the datagram's own slab range): no copy.
            unprotect_header(hk, &mut pkt.make_mut()[..h.len], h.pn_offset)
        };
        let Some((pn_len, tpn)) = unprot else {
            return Outcome::Undecryptable;
        };
        let pn = decode_pn(self.spaces[sid as usize].largest_rx, tpn, pn_len);
        let first = pkt[0];
        let header_len = h.pn_offset + pn_len;
        if h.len < header_len + TAG_LEN {
            return Outcome::Undecryptable;
        }
        // Decrypt with the right key (and phase, for 1-RTT).
        let mut used = KeyUse::Current;
        let ok = {
            let (head, rest) = pkt.make_mut().split_at_mut(header_len);
            let body = &mut rest[..h.len - header_len];
            let (ct, tag) = body.split_at_mut(body.len() - TAG_LEN);
            match sid {
                SpaceId::Data if zero => self
                    .zero_rtt
                    .as_ref()
                    .is_some_and(|k| k.packet.open(pn, head, ct, tag)),
                SpaceId::Data => {
                    let k = self.one_rtt.as_ref().expect("checked above");
                    let phase = first & 0x04 != 0;
                    if phase == k.phase {
                        k.remote.open(pn, head, ct, tag)
                    } else if let (Some((prev, _)), true) = (
                        &k.prev_remote,
                        self.phase_first_rx.is_none_or(|start| pn < start),
                    ) {
                        // A late packet of the previous phase.
                        used = KeyUse::Prev;
                        prev.open(pn, head, ct, tag)
                    } else {
                        used = KeyUse::Next;
                        k.next_remote.open(pn, head, ct, tag)
                    }
                }
                s => self.spaces[s as usize]
                    .keys
                    .as_ref()
                    .is_some_and(|k| k.remote.packet.open(pn, head, ct, tag)),
            }
        };
        if !ok {
            if h.ty == PacketType::Short && h.len == dgram_len && self.is_stateless_reset(&pkt[..])
            {
                self.drain_now(ConnectionError::Reset);
                return Outcome::Processed;
            }
            return Outcome::Undecryptable;
        }
        let reserved = if h.ty.is_long() {
            first & 0x0c
        } else {
            first & 0x18
        };
        if reserved != 0 {
            self.close_transport(
                now,
                TransportError::new(code::PROTOCOL_VIOLATION, "reserved header bits set"),
            );
            return Outcome::Processed;
        }
        if sid == SpaceId::Data && !zero {
            match used {
                KeyUse::Next => {
                    // The peer updated its keys: follow (RFC 9001 section 6.2).
                    if !self.confirmed && self.side == Side::Server && !self.tls_done {
                        self.close_transport(
                            now,
                            TransportError::new(
                                code::KEY_UPDATE_ERROR,
                                "key update before the handshake completed",
                            ),
                        );
                        return Outcome::Processed;
                    }
                    let keep = now + self.pto() * 3;
                    if let Some(k) = self.one_rtt.as_mut() {
                        k.update(keep);
                    }
                    self.phase_first_rx = Some(pn);
                    self.phase_first_sent = self.spaces[2].next_pn;
                    self.phase_acked = false;
                }
                KeyUse::Current => {
                    if self.phase_first_rx.is_none_or(|s| pn < s) {
                        self.phase_first_rx = Some(pn);
                    }
                }
                KeyUse::Prev => {}
            }
        }
        // Duplicates.
        {
            let sp = &mut self.spaces[sid as usize];
            if pn < sp.seen_floor || !sp.seen.insert_one(pn) {
                return Outcome::Processed;
            }
            if sp.seen.len() > 512 {
                if let Some(r) = sp.seen.first() {
                    sp.seen_floor = r.end;
                }
                sp.seen.keep_highest(512);
            }
        }
        let ce = self.ecn.on_received(sid as usize, self.rx_ecn);
        self.last_rx = now;
        self.eliciting_since_rx = false;
        self.reset_idle(now);
        if self.side == Side::Server && sid == SpaceId::Handshake {
            // The client got our Initial: its address is validated and Initial keys go.
            self.path.validated = true;
            self.discard_space(now, SpaceId::Initial);
        }
        if self.side == Side::Client && !self.got_server_packet {
            self.got_server_packet = true;
            if let Some(r) = self.remote_cids.get_mut(&0) {
                r.cid = h.scid;
            }
            self.peer_initial_scid = Some(h.scid);
        }
        let payload = pkt.share().slice(header_len..h.len - TAG_LEN);
        if payload.is_empty() {
            self.close_transport(
                now,
                TransportError::new(code::PROTOCOL_VIOLATION, "packet without frames"),
            );
            return Outcome::Processed;
        }
        let migrating = sid == SpaceId::Data && from != self.path.remote;
        let refused = match self.side {
            // A client hears from its server's address only, and from the path it probes.
            Side::Client => !self.probing_from(from),
            Side::Server => !self.cfg.migration || !self.confirmed,
        };
        if migrating && refused {
            // No migration: ignore packets from elsewhere.
            return Outcome::Processed;
        }
        let mut eliciting = false;
        let mut non_probing = false;
        let mut r = Reader::new(&payload);
        while !r.is_empty() {
            let f = match frame::parse(&mut r) {
                Ok(f) => f,
                Err(e) => {
                    self.close_transport(now, e);
                    return Outcome::Processed;
                }
            };
            if (sid != SpaceId::Data && !f.allowed_in_handshake()) || (zero && !f.allowed_in_0rtt())
            {
                self.close_transport(
                    now,
                    TransportError::new(
                        code::PROTOCOL_VIOLATION,
                        "frame not allowed in this packet type",
                    ),
                );
                return Outcome::Processed;
            }
            eliciting |= f.ack_eliciting();
            non_probing |= !f.probing();
            self.rx_early = zero;
            let r = self.on_frame(now, sid, from, &payload, f);
            self.rx_early = false;
            if let Err(e) = r {
                self.close_transport(now, e);
                return Outcome::Processed;
            }
            if self.is_closed() {
                return Outcome::Processed;
            }
        }
        // Acknowledgment bookkeeping.
        let sp = &mut self.spaces[sid as usize];
        sp.rx.insert_one(pn);
        sp.rx.keep_highest(MAX_ACK_RANGES * 4);
        let out_of_order = sp.largest_rx.is_some_and(|l| pn != l + 1);
        let is_largest = sp.largest_rx.is_none_or(|l| pn > l);
        if is_largest {
            sp.largest_rx = Some(pn);
            sp.largest_rx_time = Some(now);
        }
        if eliciting {
            sp.rx_new = true;
            sp.eliciting_since_ack += 1;
            // CE-marked packets are acknowledged at once (RFC 9000 section 13.2.1).
            if sid != SpaceId::Data || sp.eliciting_since_ack >= 2 || out_of_order || ce {
                sp.ack_now = true;
            } else if sp.ack_deadline.is_none() {
                sp.ack_deadline = Some(now + LOCAL_MAX_ACK_DELAY);
            }
        }
        if migrating && non_probing && is_largest && self.side == Side::Server {
            self.follow_peer(now, from, dgram_len);
            if let Err(e) = self.retire_bound() {
                self.close_transport(now, e);
                return Outcome::Processed;
            }
        }
        Outcome::Processed
    }

    fn on_version_negotiation(&mut self, now: Instant, list: &[u8], vn_dcid: &ConnectionId) {
        if self.side != Side::Client || self.got_server_packet || !self.is_handshaking() {
            return;
        }
        // RFC 9000 section 6.2: the packet must echo the client's original Destination
        // Connection ID, or it is discarded.
        if vn_dcid != &self.orig_dcid {
            return;
        }
        let mut r = Reader::new(list);
        let mut other = None;
        while let Some(v) = r.u32() {
            if v == self.version {
                // A VN listing our version is bogus (RFC 9000 section 6.2): ignore it.
                return;
            }
            if supported(v) && self.cfg.versions.contains(&v) && other.is_none() {
                other = Some(v);
            }
        }
        // Start over in a version both sides speak, once.
        if let Some(v) = other {
            if self.restart(now, v) {
                return;
            }
        }
        self.drain_now(ConnectionError::VersionMismatch);
    }

    fn on_retry(&mut self, _now: Instant, pkt: &[u8], h: &Pkt) {
        if self.side != Side::Client || self.got_server_packet || self.retry_scid.is_some() {
            return;
        }
        let (body, tag) = pkt.split_at(pkt.len() - TAG_LEN);
        if h.version != self.version {
            return;
        }
        let want = super::super::crypto::retry_tag(self.version, &self.orig_dcid, body);
        if !akio_crypto::ct_eq(&want, tag) || h.token.is_empty() || h.scid == self.orig_dcid {
            return;
        }
        self.retry_scid = Some(h.scid);
        self.retry_token = h.token.clone();
        if let Some(r) = self.remote_cids.get_mut(&0) {
            r.cid = h.scid;
        }
        self.spaces[0].keys = Some(initial_keys(&h.scid, true, self.version));
        // The server kept nothing: everything sent in Initial packets goes again.
        let sent: Vec<Sent> = self.spaces[0].sent.drain().collect();
        for p in sent {
            if p.in_flight {
                self.bytes_in_flight = self.bytes_in_flight.saturating_sub(u64::from(p.size));
            }
            for f in p.frames {
                if let SentFrame::Crypto { off, len } = f {
                    self.spaces[0].crypto_send.on_lost(off..off + len, false);
                }
            }
        }
        self.spaces[0].eliciting_in_flight = 0;
        self.spaces[0].loss_time = None;
        self.pto_count = 0;
        // 0-RTT packets went to a connection that does not exist: send their data again, to
        // the new connection ID (RFC 9000 section 17.2.5.3).
        self.requeue_zero_rtt();
    }

    fn on_frame(
        &mut self,
        now: Instant,
        sid: SpaceId,
        from: SocketAddr,
        payload: &Bytes,
        f: Frame<'_>,
    ) -> Result<(), TransportError> {
        match f {
            Frame::Padding | Frame::Ping => {}
            Frame::Ack { ranges, delay, ecn } => self.on_ack(now, sid, ranges, delay, ecn)?,
            Frame::Crypto { offset, data } => {
                let sp = &mut self.spaces[sid as usize];
                let end = offset.saturating_add(data.len() as u64);
                if end.saturating_sub(sp.crypto_recv.read_offset()) > MAX_CRYPTO_BUFFER {
                    return Err(TransportError::new(
                        code::CRYPTO_BUFFER_EXCEEDED,
                        "CRYPTO data beyond buffer limit",
                    ));
                }
                sp.crypto_recv.insert(offset, payload.slice(data), false)?;
                if sp.crypto_recv.buffered() > MAX_CRYPTO_BUFFER
                    || sp.crypto_recv.fragments() > max_fragments(MAX_CRYPTO_BUFFER)
                {
                    return Err(TransportError::new(
                        code::CRYPTO_BUFFER_EXCEEDED,
                        "too much out-of-order CRYPTO data",
                    ));
                }
                while let Some(chunk) = self.spaces[sid as usize].crypto_recv.pop() {
                    // A server that may switch versions reads the whole ClientHello first.
                    let held = match (&self.compat, sid) {
                        (Some(_), SpaceId::Initial) => match self.compat_hold(&chunk) {
                            Some(all) => Some(all),
                            None => continue,
                        },
                        _ => None,
                    };
                    let data = held.as_deref().unwrap_or(&chunk);
                    if let Err(e) = self.tls.read_handshake(sid.level(), data) {
                        return Err(TransportError::new(
                            code::CRYPTO_ERROR + u64::from(e.alert.code()),
                            e.to_string(),
                        ));
                    }
                }
                self.drain_tls(now);
            }
            Frame::NewToken(t) => {
                if self.side == Side::Server {
                    return Err(TransportError::new(
                        code::PROTOCOL_VIOLATION,
                        "NEW_TOKEN from a client",
                    ));
                }
                self.ep_events
                    .push_back(EndpointEvent::NewToken(ClientToken {
                        version: self.version,
                        data: t.to_vec(),
                    }));
            }
            Frame::Stream {
                id,
                offset,
                data,
                fin,
            } => {
                self.on_stream_frame(id, offset, payload.slice(data), fin)?;
            }
            Frame::ResetStream {
                id,
                code,
                final_size,
            } => self.on_reset_stream(id, code, final_size)?,
            Frame::StopSending { id, code } => self.on_stop_sending(id, code)?,
            Frame::MaxData(m) => {
                if m > self.tx_max_data {
                    self.tx_max_data = m;
                    self.requeue_all_streams();
                }
            }
            Frame::MaxStreamData { id, max } => self.on_max_stream_data(id, max)?,
            Frame::MaxStreams { bidi, max } => self.on_max_streams(bidi, max)?,
            Frame::DataBlocked(_) => {}
            Frame::StreamDataBlocked { id, .. } => {
                self.check_stream_id(id, false)?;
            }
            Frame::StreamsBlocked { max, .. } => {
                if max > 1 << 60 {
                    return Err(TransportError::new(
                        code::STREAM_LIMIT_ERROR,
                        "STREAMS_BLOCKED above 2^60",
                    ));
                }
            }
            Frame::NewConnectionId {
                seq,
                retire_prior_to,
                cid,
                token,
            } => {
                self.on_new_cid(seq, retire_prior_to, cid, token)?;
                // A migration may have waited for a connection ID.
                self.try_start_probe(now);
            }
            Frame::RetireConnectionId(seq) => self.on_retire_cid(seq)?,
            Frame::PathChallenge(d) => {
                if self.pending.path_responses.len() < 4 {
                    self.pending.path_responses.push_back((from, d));
                }
            }
            Frame::PathResponse(d) => {
                if self.on_probe_response(now, d) {
                    // The client moved to the probed path.
                } else if self.path.challenge == Some(d) {
                    self.path.validated = true;
                    self.path.challenge = None;
                    self.path.challenge_deadline = None;
                    self.prev_path = None;
                }
            }
            Frame::ConnectionClose {
                app,
                code,
                frame: _,
                reason,
            } => {
                let reason = reason.to_vec();
                let e = if app {
                    ConnectionError::ApplicationClosed { code, reason }
                } else {
                    ConnectionError::ConnectionClosed { code, reason }
                };
                self.enter_draining(now, e);
            }
            Frame::HandshakeDone => {
                if self.side == Side::Server {
                    return Err(TransportError::new(
                        code::PROTOCOL_VIOLATION,
                        "HANDSHAKE_DONE from a client",
                    ));
                }
                self.confirm(now);
            }
            Frame::Datagram(r) => {
                let Some(cap) = self.cfg.transport.datagram_receive_buffer_size else {
                    return Err(TransportError::new(
                        code::PROTOCOL_VIOLATION,
                        "DATAGRAM frames not accepted",
                    ));
                };
                // RFC 9221 allows dropping datagrams: keep only what fits the configured
                // receive buffer, counting what is already queued for the application.
                let d = payload.slice(r);
                if d.len() <= cap && self.dgram_rx_bytes.saturating_add(d.len()) <= cap {
                    self.dgram_rx_bytes += d.len();
                    self.events.push_back(Event::Datagram(d, self.rx_early));
                }
            }
        }
        Ok(())
    }

    // ---- connection IDs ----

    fn on_new_cid(
        &mut self,
        seq: u64,
        rpt: u64,
        cid: ConnectionId,
        token: ResetToken,
    ) -> Result<(), TransportError> {
        if self.remote_cid().is_empty() {
            return Err(TransportError::new(
                code::PROTOCOL_VIOLATION,
                "NEW_CONNECTION_ID with zero-length IDs",
            ));
        }
        if let Some(old) = self.remote_cids.get(&seq) {
            if old.cid != cid {
                return Err(TransportError::new(
                    code::PROTOCOL_VIOLATION,
                    "connection id sequence reused",
                ));
            }
            return Ok(());
        }
        if seq < self.remote_retire_prior_to {
            // Already retired by an earlier frame.
            self.pending.retire_cids.insert(seq);
            return self.retire_bound();
        }
        self.remote_cids.insert(
            seq,
            RemoteCid {
                cid,
                token: Some(token),
            },
        );
        if rpt > self.remote_retire_prior_to {
            self.remote_retire_prior_to = rpt;
            let old: Vec<u64> = self.remote_cids.range(..rpt).map(|(s, _)| *s).collect();
            for s in old {
                self.remote_cids.remove(&s);
                self.pending.retire_cids.insert(s);
            }
            if self.remote_seq < rpt {
                if let Some((&s, _)) = self.remote_cids.iter().next() {
                    self.remote_seq = s;
                }
            }
        }
        if self.remote_cids.len() as u64 > LOCAL_CID_LIMIT {
            return Err(TransportError::new(
                code::CONNECTION_ID_LIMIT_ERROR,
                "too many connection ids",
            ));
        }
        self.retire_bound()
    }

    /// Refuses a peer that makes us retire connection IDs faster than the
    /// RETIRE_CONNECTION_ID frames for them can be sent (RFC 9000 §5.1.2).
    pub(super) fn retire_bound(&self) -> Result<(), TransportError> {
        if self.pending.retire_cids.len() > MAX_PENDING_RETIRE {
            return Err(TransportError::new(
                code::CONNECTION_ID_LIMIT_ERROR,
                "connection ids retired faster than they can be sent",
            ));
        }
        Ok(())
    }

    fn on_retire_cid(&mut self, seq: u64) -> Result<(), TransportError> {
        if seq >= self.next_local_seq {
            return Err(TransportError::new(
                code::PROTOCOL_VIOLATION,
                "retiring an unissued connection id",
            ));
        }
        if let Some(cid) = self.local_cids.remove(&seq) {
            self.ep_events.push_back(EndpointEvent::RetireCid(cid));
            if self.confirmed {
                self.issue_cids()?;
            }
        }
        Ok(())
    }

    // ---- migration ----

    /// The client's address changed (server): validate it and follow.
    fn follow_peer(&mut self, now: Instant, from: SocketAddr, dgram_len: usize) {
        let same_ip = from.ip() == self.path.remote.ip();
        let mut p = Path::new(from, false);
        p.recv_bytes = dgram_len as u64;
        let mut d = [0u8; 8];
        self.rng.fill(&mut d);
        p.challenge = Some(d);
        p.challenge_sent = Some(now);
        p.challenge_deadline = Some(now + self.rtt.pto_base() * 2);
        self.pending.path_challenge = true;
        self.prev_path = Some(std::mem::replace(&mut self.path, p));
        if !same_ip {
            self.cc.reset();
            self.rtt = Rtt::new(self.cfg.transport.initial_rtt);
        }
        self.ecn.new_path(self.cfg.ecn());
        // A fresh connection ID for the new path, if the peer gave us one (RFC 9000 9.5): the
        // one already used to answer its probes there, if any.
        let reserved = self
            .path_cids
            .iter()
            .find(|(a, _)| *a == from)
            .map(|(_, s)| *s);
        let next = reserved
            .filter(|s| self.remote_cids.contains_key(s))
            .or_else(|| {
                let used: Vec<u64> = self.path_cids.iter().map(|(_, s)| *s).collect();
                self.remote_cids
                    .range(self.remote_seq + 1..)
                    .map(|(s, _)| *s)
                    .find(|s| !used.contains(s))
            });
        if let Some(s) = next {
            let old = self.remote_seq;
            self.remote_seq = s;
            self.remote_cids.remove(&old);
            self.pending.retire_cids.insert(old);
        }
        self.path_cids.retain(|(a, _)| *a == from);
    }

    /// The connection ID to send to `to`, a peer address other than the current path's: one
    /// not used on another path, kept for that address (the current one when none is spare).
    pub(super) fn path_cid(&mut self, to: SocketAddr) -> ConnectionId {
        if to == self.path.remote {
            return self.remote_cid();
        }
        if let Some(c) = self
            .path_cids
            .iter()
            .find(|(a, _)| *a == to)
            .and_then(|(_, s)| self.remote_cids.get(s))
        {
            return c.cid;
        }
        let used: Vec<u64> = self.path_cids.iter().map(|(_, s)| *s).collect();
        let probe = self.probe.as_ref().and_then(|p| p.cid_seq);
        let spare = self
            .remote_cids
            .range(self.remote_seq + 1..)
            .map(|(s, _)| *s)
            .find(|s| !used.contains(s) && Some(*s) != probe);
        match spare {
            Some(s) if self.path_cids.len() < 4 => {
                self.path_cids.push((to, s));
                self.remote_cids[&s].cid
            }
            _ => self.remote_cid(),
        }
    }

    // ---- acknowledgments and loss detection ----

    fn on_ack(
        &mut self,
        now: Instant,
        sid: SpaceId,
        ranges: AckRanges<'_>,
        delay: u64,
        ecn: Option<[u64; 3]>,
    ) -> Result<(), TransportError> {
        // The packets this acknowledgment takes out, in a list kept for the next one.
        let mut newly = std::mem::take(&mut self.acked_scratch);
        let r = self.on_ack_with(now, sid, ranges, delay, ecn, &mut newly);
        newly.clear();
        if newly.capacity() <= ACKED_SCRATCH_MAX {
            self.acked_scratch = newly;
        }
        r
    }

    fn on_ack_with(
        &mut self,
        now: Instant,
        sid: SpaceId,
        ranges: AckRanges<'_>,
        delay: u64,
        ecn: Option<[u64; 3]>,
        newly: &mut Vec<(u64, Sent)>,
    ) -> Result<(), TransportError> {
        let largest = ranges.largest();
        if largest >= self.spaces[sid as usize].next_pn {
            return Err(TransportError::new(
                code::PROTOCOL_VIOLATION,
                "ACK of an unsent packet",
            ));
        }
        let raised;
        {
            let sp = &mut self.spaces[sid as usize];
            for r in ranges.iter() {
                sp.sent.remove_range(r, newly);
            }
            if newly.is_empty() {
                return Ok(());
            }
            raised = sp.largest_acked.is_none_or(|l| largest > l);
            if raised {
                sp.largest_acked = Some(largest);
            }
        }
        // ECN validation, on ACK frames that raise the largest acknowledged only (older ones
        // carry older counts, RFC 9000 section 13.4.2.1).
        if raised {
            let marked = newly.iter().filter(|(_, p)| p.ecn).count() as u64;
            let largest_sent = newly
                .iter()
                .find(|(pn, _)| *pn == largest)
                .map(|(_, p)| p.time);
            if let ecn::AckEcn::Congestion(ce) = self.ecn.on_ack(sid as usize, marked, ecn) {
                self.cc.on_lost(ce * u64::from(self.mtu));
                if let Some(t) = largest_sent {
                    let before = self.cc.events;
                    self.cc.on_congestion(now, t);
                    if self.cc.events > before {
                        self.stats.ecn_ce_events += 1;
                    }
                }
            }
        }
        // An RTT sample from the largest acknowledged, if newly acknowledged.
        let mut rtt_sample = None;
        if let Some((_, p)) = newly.iter().find(|(pn, _)| *pn == largest) {
            if newly.iter().any(|(_, p)| p.ack_eliciting) {
                let latest = now.saturating_duration_since(p.time);
                let mut ack_delay = if sid == SpaceId::Data {
                    Duration::from_micros(
                        delay.saturating_mul(1 << self.peer.ack_delay_exponent.min(20)),
                    )
                } else {
                    Duration::ZERO
                };
                if self.confirmed {
                    ack_delay = ack_delay.min(Duration::from_millis(self.peer.max_ack_delay));
                }
                // Not from a packet that waited for its keys here: that wait is no round trip
                // (a server answering 0-RTT sends 1-RTT ACKs the client reads only later).
                // Nor from 0-RTT or 0.5-RTT packets: the peer could not read them yet.
                let early =
                    sid == SpaceId::Data && self.zero_rtt_last_pn.is_some_and(|l| largest <= l);
                if !self.rx_late && !early {
                    self.rtt.update(latest, ack_delay);
                    rtt_sample = Some(latest);
                }
                self.first_rtt_sample.get_or_insert(now);
                self.spaces[sid as usize].largest_acked_time = Some(p.time);
            }
        }
        let app_limited = self.app_limited;
        // The delivery-rate sample of this acknowledgment: from the newest packet it covers.
        let mut rs = RateSample {
            total_delivered: 0,
            prior_delivered: 0,
            delivered: 0,
            interval: Duration::ZERO,
            acked: 0,
            app_limited: false,
            rtt: rtt_sample,
        };
        // The newest packet acknowledged: sent at, ages of its flight's first send and of the
        // last delivery before it.
        let mut newest: Option<(Instant, u32, u32)> = None;
        let sampling = self.cc.wants_rate_samples();
        for (pn, mut p) in newly.drain(..) {
            if sampling && p.in_flight && !p.mtu_probe {
                let d = &mut self.dlv;
                d.delivered += u64::from(p.size);
                d.delivered_time = now;
                rs.acked += u64::from(p.size);
                if newest.is_none() || p.delivered >= rs.prior_delivered {
                    rs.prior_delivered = p.delivered;
                    rs.app_limited = p.app_limited;
                    newest = Some((p.time, p.first_sent_age, p.delivered_age));
                    d.first_sent = p.time;
                }
            }
            if p.in_flight {
                self.bytes_in_flight = self.bytes_in_flight.saturating_sub(u64::from(p.size));
                if p.ack_eliciting {
                    let sp = &mut self.spaces[sid as usize];
                    sp.eliciting_in_flight = sp.eliciting_in_flight.saturating_sub(1);
                }
            }
            if p.mtu_probe {
                self.on_mtu_probe_acked(p.size);
            } else if p.in_flight {
                self.cc
                    .on_ack(now, p.time, u64::from(p.size), &self.rtt, app_limited);
            }
            if sid == SpaceId::Data && pn >= self.phase_first_sent {
                self.phase_acked = true;
            }
            let mut frames = std::mem::take(&mut p.frames);
            for f in frames.drain(..) {
                self.on_frame_acked(sid, f);
            }
            self.recycle_frames(frames);
        }
        if let Some((sent, first_age, delivered_age)) = newest {
            let back = |us: u32| {
                sent.checked_sub(Duration::from_micros(u64::from(us)))
                    .unwrap_or(sent)
            };
            let (first_sent, delivered_time) = (back(first_age), back(delivered_age));
            let d = &mut self.dlv;
            if d.app_limited_until != 0 && d.delivered > d.app_limited_until {
                d.app_limited_until = 0;
            }
            rs.total_delivered = d.delivered;
            rs.delivered = d.delivered - rs.prior_delivered;
            let send_elapsed = sent.saturating_duration_since(first_sent);
            let ack_elapsed = now.saturating_duration_since(delivered_time);
            rs.interval = send_elapsed.max(ack_elapsed);
        }
        self.detect_lost(now, sid);
        if newest.is_some() {
            self.cc.on_ack_event(now, &rs, self.bytes_in_flight);
        }
        self.pto_count = 0;
        self.retire_bound()?;
        Ok(())
    }

    /// Keeps an emptied frame list for a later packet: as many as there are 1-RTT packets in
    /// flight (one receive batch can acknowledge most of them before anything is sent), at
    /// least [`SPARE_FRAMES_MIN`] and at most [`SPARE_FRAMES_MAX`].
    pub(super) fn recycle_frames(&mut self, frames: Vec<SentFrame>) {
        let cap = SPARE_FRAMES_MIN
            .max(self.spaces[SpaceId::Data as usize].sent.len())
            .min(SPARE_FRAMES_MAX);
        if self.spare_frames.len() < cap
            && frames.capacity() > 0
            && frames.capacity() <= SPARE_FRAME_VEC_CAP
        {
            self.spare_frames.push(frames);
        }
    }

    fn on_frame_acked(&mut self, sid: SpaceId, f: SentFrame) {
        match f {
            SentFrame::Stream { id, off, len, fin } => self.on_stream_acked(id, off, len, fin),
            SentFrame::Crypto { off, len } => {
                self.spaces[sid as usize]
                    .crypto_send
                    .on_ack(off..off + len, false);
            }
            SentFrame::Ack(largest) => {
                let sp = &mut self.spaces[sid as usize];
                sp.rx.remove_below(largest + 1);
                if sp.rx.is_empty() {
                    sp.rx_new = false;
                }
            }
            SentFrame::ResetStream(id) => self.on_reset_acked(id),
            _ => {}
        }
    }

    pub(super) fn on_frame_lost(&mut self, sid: SpaceId, f: SentFrame) {
        match f {
            SentFrame::Stream { id, off, len, fin } => self.on_stream_lost(id, off, len, fin),
            SentFrame::Crypto { off, len } => {
                self.spaces[sid as usize]
                    .crypto_send
                    .on_lost(off..off + len, false);
            }
            SentFrame::Ack(_) | SentFrame::PathChallenge => {}
            SentFrame::ResetStream(id) => {
                if self.streams.get(&id).is_some_and(|s| {
                    s.send
                        .as_ref()
                        .is_some_and(|x| x.reset.is_some_and(|r| !r.2))
                }) {
                    self.pending.reset_stream.insert(id);
                }
            }
            SentFrame::StopSending(id) => {
                if self
                    .streams
                    .get(&id)
                    .is_some_and(|s| s.recv.as_ref().is_some_and(|r| !r.done))
                {
                    self.pending.stop_sending.insert(id);
                }
            }
            SentFrame::MaxData => self.pending.max_data = true,
            SentFrame::MaxStreamData(id) => {
                if self
                    .streams
                    .get(&id)
                    .is_some_and(|s| s.recv.as_ref().is_some_and(|r| !r.done))
                {
                    self.pending.max_stream_data.insert(id);
                }
            }
            SentFrame::MaxStreams(bidi) => {
                if bidi {
                    self.pending.max_streams_bidi = true;
                } else {
                    self.pending.max_streams_uni = true;
                }
            }
            SentFrame::DataBlocked | SentFrame::StreamDataBlocked | SentFrame::StreamsBlocked => {}
            SentFrame::NewCid(seq) => {
                if self.local_cids.contains_key(&seq)
                    && !self.pending.new_cids.contains(&seq)
                    && self.pending.new_cids.len() < MAX_PENDING_NEW_CIDS
                {
                    self.pending.new_cids.push(seq);
                }
            }
            SentFrame::RetireCid(seq) => {
                self.pending.retire_cids.insert(seq);
            }
            SentFrame::HandshakeDone => self.pending.handshake_done = true,
            SentFrame::NewToken(t) => self.pending.new_token = Some(t),
        }
    }

    pub(super) fn detect_lost(&mut self, now: Instant, sid: SpaceId) {
        let loss_delay = self.rtt.loss_delay();
        let sp = &mut self.spaces[sid as usize];
        let Some(largest) = sp.largest_acked else {
            return;
        };
        let lost_send_time = now.checked_sub(loss_delay);
        sp.loss_time = None;
        let mut lost: Vec<u64> = Vec::new();
        for (pn, p) in sp.sent.up_to(largest) {
            if lost_send_time.is_some_and(|t| p.time <= t) || largest >= pn + PACKET_THRESHOLD {
                lost.push(pn);
            } else {
                let t = p.time + loss_delay;
                sp.loss_time = Some(sp.loss_time.map_or(t, |l| l.min(t)));
            }
        }
        if lost.is_empty() {
            return;
        }
        let mut latest_lost: Option<Instant> = None;
        let mut run: Vec<(u64, Instant)> = Vec::new();
        let mut persistent = false;
        let pc = (self.rtt.smoothed
            + (self.rtt.var * 4).max(GRANULARITY)
            + Duration::from_millis(self.peer.max_ack_delay))
            * PERSISTENT_CONGESTION_THRESHOLD;
        let mut packets = Vec::with_capacity(lost.len());
        for pn in lost {
            if let Some(p) = self.spaces[sid as usize].sent.remove(pn) {
                packets.push((pn, p));
            }
        }
        for (pn, mut p) in packets {
            if p.in_flight {
                self.bytes_in_flight = self.bytes_in_flight.saturating_sub(u64::from(p.size));
                if p.ack_eliciting {
                    let sp = &mut self.spaces[sid as usize];
                    sp.eliciting_in_flight = sp.eliciting_in_flight.saturating_sub(1);
                }
            }
            if p.ecn {
                self.ecn.on_marked_lost();
            }
            if p.mtu_probe {
                self.on_mtu_probe_lost(p.size);
            } else {
                if p.in_flight {
                    // Lost ACK-only packets are not counted: nothing is resent for them.
                    self.stats.lost_packets += 1;
                    self.stats.lost_bytes += u64::from(p.size);
                    self.cc.on_lost(u64::from(p.size));
                    latest_lost = Some(latest_lost.map_or(p.time, |l| l.max(p.time)));
                }
                if p.ack_eliciting && self.first_rtt_sample.is_some_and(|f| p.time >= f) {
                    if run.last().is_some_and(|&(last, _)| last + 1 != pn) {
                        run.clear();
                    }
                    run.push((pn, p.time));
                    if let (Some(a), Some(b)) = (run.first(), run.last()) {
                        if b.1.saturating_duration_since(a.1) > pc {
                            persistent = true;
                        }
                    }
                }
            }
            let mut frames = std::mem::take(&mut p.frames);
            for f in frames.drain(..) {
                self.on_frame_lost(sid, f);
            }
            self.recycle_frames(frames);
        }
        if let Some(t) = latest_lost {
            self.cc.on_congestion(now, t);
            if persistent {
                self.cc.on_persistent_congestion();
            }
        }
    }

    /// The loss detection timer: (when, which space).
    pub(super) fn loss_timer(&self) -> Option<(Instant, SpaceId)> {
        let mut best: Option<(Instant, SpaceId)> = None;
        for id in SpaceId::ALL {
            if let Some(t) = self.spaces[id as usize].loss_time {
                if best.is_none_or(|b| t < b.0) {
                    best = Some((t, id));
                }
            }
        }
        if best.is_some() {
            return best;
        }
        if self.side == Side::Server && !self.path.validated && self.path.budget() == 0 {
            // Blocked by the amplification limit: nothing could be sent anyway.
            return None;
        }
        let backoff = 1u32 << self.pto_count.min(10);
        let base = self.rtt.pto_base();
        let any = self.eliciting_in_flight();
        if !any {
            // The client keeps probing until the server validated its address
            // (RFC 9002 section 6.2.2.1), so the handshake cannot deadlock.
            let unvalidated = self.side == Side::Client
                && !self.confirmed
                && self.spaces[1].largest_acked.is_none();
            if unvalidated && !self.is_closed() {
                let anchor = self
                    .last_eliciting_sent_any
                    .unwrap_or(self.last_rx)
                    .max(self.last_rx);
                let id = if self.spaces[1].keys.is_some() {
                    SpaceId::Handshake
                } else {
                    SpaceId::Initial
                };
                return Some((anchor + base * backoff, id));
            }
            return None;
        }
        for id in SpaceId::ALL {
            let sp = &self.spaces[id as usize];
            if sp.eliciting_in_flight == 0 || sp.discarded {
                continue;
            }
            let mut d = base * backoff;
            if id == SpaceId::Data {
                if !self.confirmed {
                    continue;
                }
                d += Duration::from_millis(self.peer.max_ack_delay) * backoff;
            }
            if let Some(last) = sp.last_eliciting_sent {
                let t = last + d;
                if best.is_none_or(|b| t < b.0) {
                    best = Some((t, id));
                }
            }
        }
        best
    }

    pub(super) fn on_loss_timer(&mut self, now: Instant, sid: SpaceId) {
        if self.spaces[sid as usize]
            .loss_time
            .is_some_and(|t| t <= now)
        {
            self.detect_lost(now, sid);
            if let Err(e) = self.retire_bound() {
                self.close_transport(now, e);
            }
            return;
        }
        self.pto_count += 1;
        self.ecn.on_pto();
        let any = self.eliciting_in_flight();
        if !any {
            let sp = &mut self.spaces[sid as usize];
            sp.probes = 1;
            // Anti-deadlock probes carry the handshake data again.
            self.requeue_for_probe(sid, true);
            return;
        }
        self.spaces[sid as usize].probes = 2;
        self.requeue_for_probe(sid, sid != SpaceId::Data);
    }

    /// Whether ack-eliciting packets are in flight that the probe timer covers: not 0-RTT
    /// ones before the handshake is confirmed (no application data PTO then, RFC 9002
    /// section 6.2.1), or a client waiting on them would not probe the handshake.
    fn eliciting_in_flight(&self) -> bool {
        self.spaces.iter().enumerate().any(|(i, s)| {
            s.eliciting_in_flight > 0 && (i != SpaceId::Data as usize || self.confirmed)
        })
    }

    /// Queues the data of in-flight packets again so a probe carries it (they stay in flight).
    fn requeue_for_probe(&mut self, sid: SpaceId, all: bool) {
        let frames: Vec<SentFrame> = {
            let sp = &self.spaces[sid as usize];
            let take = if all { usize::MAX } else { 2 };
            sp.sent
                .values()
                .filter(|p| p.ack_eliciting)
                .take(take)
                .flat_map(|p| p.frames.iter().cloned())
                .collect()
        };
        for f in frames {
            match f {
                SentFrame::Stream { .. } | SentFrame::Crypto { .. } => self.on_frame_lost(sid, f),
                _ => {}
            }
        }
        if sid == SpaceId::Handshake || sid == SpaceId::Initial {
            // The peer may have lost all of it: resend unacknowledged CRYPTO data from the start.
            let sp = &mut self.spaces[sid as usize];
            let end = sp.crypto_send.sent();
            sp.crypto_send.on_lost(0..end, false);
        }
    }

    fn on_mtu_probe_acked(&mut self, size: u16) {
        self.mtu_in_flight = None;
        if size > self.mtu {
            self.mtu = size;
            self.cc.set_mtu(size);
            self.stats.current_mtu = size;
        }
        self.mtu_probe = if self.mtu_upper.saturating_sub(self.mtu) >= 20 {
            Some((self.next_probe_size(), 0))
        } else {
            None
        };
    }

    fn on_mtu_probe_lost(&mut self, size: u16) {
        self.mtu_in_flight = None;
        let Some((s, tries)) = self.mtu_probe else {
            return;
        };
        if s != size {
            return;
        }
        if tries + 1 < 3 {
            self.mtu_probe = Some((s, tries + 1));
            return;
        }
        self.mtu_upper = size - 1;
        self.mtu_probe = if self.mtu_upper.saturating_sub(self.mtu) >= 20 {
            Some((self.next_probe_size(), 0))
        } else {
            None
        };
    }

    pub(super) fn next_probe_size(&self) -> u16 {
        // Try the upper bound first (the common case: a 1500-byte Ethernet path), then bisect.
        if self.mtu_probe.is_none() && self.mtu_upper == MTU_PROBE_MAX.max(self.mtu) {
            return self.mtu_upper;
        }
        self.mtu + (self.mtu_upper - self.mtu).div_ceil(2)
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::sim::Sim;
    use super::*;
    use crate::types::TransportConfig;

    #[test]
    fn retire_queue_is_bounded() {
        // A peer that sends NEW_CONNECTION_ID frames each retiring the one before, while our
        // RETIRE_CONNECTION_ID frames are not sent, fills the retire queue; past its bound the
        // connection closes instead of growing it.
        let (mut sim, tls) = Sim::default_pair(9);
        sim.handshake(&tls, ConnConfig::new(TransportConfig::default(), true));
        let c = sim.sconn();
        c.pending.retire_cids.clear();
        let cid = |n: u64| ConnectionId::new(&n.to_be_bytes()).unwrap();
        let mut seq = c.remote_cids.keys().next_back().copied().unwrap_or(0);
        let err = loop {
            seq += 1;
            match c.on_new_cid(seq, seq, cid(seq), [0; 16]) {
                Ok(()) => assert!(c.pending.retire_cids.len() <= MAX_PENDING_RETIRE),
                Err(e) => break e,
            }
            assert!(
                seq < 10 * MAX_PENDING_RETIRE as u64,
                "the retire queue grew unbounded"
            );
        };
        assert_eq!(err.code, code::CONNECTION_ID_LIMIT_ERROR);
        // A frame naming an ID already retired adds to the queue under the same bound.
        let err = c.on_new_cid(0, 0, cid(0), [0; 16]).unwrap_err();
        assert_eq!(err.code, code::CONNECTION_ID_LIMIT_ERROR);
    }

    #[test]
    fn new_cid_reissue_queue_is_bounded() {
        let (mut sim, tls) = Sim::default_pair(10);
        sim.handshake(&tls, ConnConfig::new(TransportConfig::default(), true));
        let c = sim.sconn();
        c.pending.new_cids.clear();
        let mut err = None;
        for _ in 0..(MAX_PENDING_NEW_CIDS * 2) {
            let Some(&seq) = c.local_cids.keys().next() else {
                break;
            };
            match c.on_retire_cid(seq) {
                Ok(()) => assert!(c.pending.new_cids.len() <= MAX_PENDING_NEW_CIDS),
                Err(e) => {
                    err = Some(e);
                    break;
                }
            }
        }
        assert_eq!(
            err.expect("the reissue queue is bounded").code,
            code::CONNECTION_ID_LIMIT_ERROR
        );
    }

    #[test]
    fn retire_queue_bound_is_checked_after_loss() {
        let (mut sim, tls) = Sim::default_pair(12);
        sim.handshake(&tls, ConnConfig::new(TransportConfig::default(), true));
        let c = sim.sconn();
        c.pending.retire_cids.clear();
        for seq in 0..=MAX_PENDING_RETIRE as u64 {
            c.on_frame_lost(SpaceId::Data, SentFrame::RetireCid(seq));
        }
        assert!(c.retire_bound().is_err());
    }

    #[test]
    fn datagram_receive_buffer_is_enforced_and_marks_early() {
        let (mut sim, tls) = Sim::default_pair(13);
        sim.handshake(&tls, ConnConfig::new(TransportConfig::default(), true));
        let c = sim.sconn();
        c.events.clear();
        c.cfg.transport.datagram_receive_buffer_size = Some(8);
        let from = c.path.remote;
        let payload = Bytes::from(vec![7u8; 5]);
        assert!(
            c.on_frame(
                Instant::now(),
                SpaceId::Data,
                from,
                &payload,
                Frame::Datagram(0..5)
            )
            .is_ok()
        );
        // The queue is now at its 8-byte limit: the next datagram is dropped, not queued.
        let payload2 = Bytes::from(vec![8u8; 5]);
        assert!(
            c.on_frame(
                Instant::now(),
                SpaceId::Data,
                from,
                &payload2,
                Frame::Datagram(0..5)
            )
            .is_ok()
        );
        let mut datagrams = 0;
        while let Some(e) = c.poll_event() {
            if let Event::Datagram(d, early) = e {
                assert_eq!(&d[..], &[7u8; 5]);
                assert!(!early);
                datagrams += 1;
            }
        }
        assert_eq!(datagrams, 1);
        // An oversized frame is dropped too, and early data keeps its marker.
        c.cfg.transport.datagram_receive_buffer_size = Some(64);
        c.rx_early = true;
        let payload3 = Bytes::from(vec![9u8; 4]);
        assert!(
            c.on_frame(
                Instant::now(),
                SpaceId::Data,
                from,
                &payload3,
                Frame::Datagram(0..4)
            )
            .is_ok()
        );
        assert!(matches!(c.poll_event(), Some(Event::Datagram(_, true))));
        c.rx_early = false;
        let big = Bytes::from(vec![0u8; 65]);
        assert!(
            c.on_frame(
                Instant::now(),
                SpaceId::Data,
                from,
                &big,
                Frame::Datagram(0..65)
            )
            .is_ok()
        );
        assert!(c.poll_event().is_none());
    }

    #[test]
    fn crypto_offset_beyond_buffer_limit_is_crypto_buffer_exceeded() {
        let (mut sim, tls) = Sim::default_pair(14);
        sim.handshake(&tls, ConnConfig::new(TransportConfig::default(), true));
        let c = sim.sconn();
        let from = c.path.remote;
        let payload = Bytes::from_static(b"x");
        let off = c.spaces[SpaceId::Data as usize].crypto_recv.read_offset() + MAX_CRYPTO_BUFFER;
        let err = c
            .on_frame(
                Instant::now(),
                SpaceId::Data,
                from,
                &payload,
                Frame::Crypto {
                    offset: off,
                    data: 0..1,
                },
            )
            .unwrap_err();
        assert_eq!(err.code, code::CRYPTO_BUFFER_EXCEEDED);
    }

    #[test]
    fn streams_blocked_above_2_60_is_stream_limit_error() {
        let (mut sim, tls) = Sim::default_pair(15);
        sim.handshake(&tls, ConnConfig::new(TransportConfig::default(), true));
        let c = sim.sconn();
        let from = c.path.remote;
        let empty = Bytes::new();
        assert!(
            c.on_frame(
                Instant::now(),
                SpaceId::Data,
                from,
                &empty,
                Frame::StreamsBlocked {
                    bidi: true,
                    max: 1 << 60,
                },
            )
            .is_ok()
        );
        let err = c
            .on_frame(
                Instant::now(),
                SpaceId::Data,
                from,
                &empty,
                Frame::StreamsBlocked {
                    bidi: true,
                    max: (1 << 60) + 1,
                },
            )
            .unwrap_err();
        assert_eq!(err.code, code::STREAM_LIMIT_ERROR);
    }
}
