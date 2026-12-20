//! This crate's own WebRTC types: ids, media descriptions, events, candidates, the per-peer
//! configuration and the SDP change set.

use std::fmt;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::Error;

// ---- ids ----

/// A data channel id.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChannelId(pub(crate) usize);

impl fmt::Debug for ChannelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ChannelId({})", self.0)
    }
}

/// The longest media line id this crate keeps (longer remote ids are truncated).
pub(crate) const MID_MAX: usize = 16;

/// A media line id (`a=mid:` in the SDP).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Mid(MidBytes);

/// The inline text of a [`Mid`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct MidBytes {
    bytes: [u8; MID_MAX],
    len: u8,
}

impl Mid {
    /// The id as it appears in the SDP.
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0.bytes[..usize::from(self.0.len)]).unwrap_or("")
    }

    /// A mid from SDP text (truncated to 16 bytes at a character boundary).
    pub(crate) fn new(s: &str) -> Mid {
        let mut end = s.len().min(MID_MAX);
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        let mut bytes = [0u8; MID_MAX];
        bytes[..end].copy_from_slice(&s.as_bytes()[..end]);
        Mid(MidBytes {
            bytes,
            len: end as u8,
        })
    }
}

impl PartialOrd for Mid {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}

impl Ord for Mid {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(o.as_str())
    }
}

impl fmt::Debug for Mid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Mid({})", self.as_str())
    }
}

impl fmt::Display for Mid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An RTP payload type (negotiated per media line; see [`Peer::payload_type`](crate::Peer::payload_type)).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Pt(u8);

impl Pt {
    /// The payload type number.
    pub fn get(self) -> u8 {
        self.0
    }
}

impl From<u8> for Pt {
    fn from(v: u8) -> Pt {
        Pt(v)
    }
}

impl From<Pt> for u8 {
    fn from(p: Pt) -> u8 {
        p.0
    }
}

// ---- data channels ----

/// Delivery guarantees of a data channel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reliability {
    /// Every message arrives (retransmitted as needed). The default.
    #[default]
    Reliable,
    /// A message is dropped once it is this old.
    MaxPacketLifetime {
        /// Lifetime in milliseconds.
        lifetime: u16,
    },
    /// A message is dropped after this many retransmissions.
    MaxRetransmits {
        /// Retransmissions before giving up (0: send once).
        retransmits: u16,
    },
}

/// How to open a data channel. Start from `Default::default()` and set fields.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ChannelConfig {
    /// The label the other side sees.
    pub label: String,
    /// In-order delivery (default `true`).
    pub ordered: bool,
    /// Retransmission policy (default reliable).
    pub reliability: Reliability,
    /// Out-of-band negotiated channel with this SCTP stream id; `None` (default) negotiates
    /// in-band (DCEP).
    pub negotiated: Option<u16>,
    /// Sub-protocol name (default empty).
    pub protocol: String,
    /// How the SCTP stream scheduler weighs this channel against the others
    /// ([`RtcConfig::set_sctp_scheduler`]); sent to the peer in the DCEP open message
    /// (default [`ChannelPriority::Low`], the W3C default).
    pub priority: ChannelPriority,
}

impl Default for ChannelConfig {
    fn default() -> Self {
        ChannelConfig {
            label: String::new(),
            ordered: true,
            reliability: Reliability::Reliable,
            negotiated: None,
            protocol: String::new(),
            priority: ChannelPriority::Low,
        }
    }
}

impl ChannelConfig {
    /// A reliable, ordered channel labelled `label`.
    pub fn new(label: impl Into<String>) -> ChannelConfig {
        ChannelConfig {
            label: label.into(),
            ..Default::default()
        }
    }

    pub(crate) fn to_sctp(&self) -> akio_sctp::ChannelOptions {
        let mut o = akio_sctp::ChannelOptions::new(&self.label)
            .with_ordered(self.ordered)
            .with_protocol(&self.protocol)
            .with_reliability(match self.reliability {
                Reliability::Reliable => akio_sctp::Reliability::Reliable,
                Reliability::MaxPacketLifetime { lifetime } => {
                    akio_sctp::Reliability::MaxLifetime(lifetime)
                }
                Reliability::MaxRetransmits { retransmits } => {
                    akio_sctp::Reliability::MaxRetransmits(retransmits)
                }
            });
        if let Some(id) = self.negotiated {
            o = o.with_negotiated(id);
        }
        o.with_priority(self.priority.dcep_value())
    }

    /// Sets [`priority`](Self::priority).
    #[must_use]
    pub fn with_priority(mut self, priority: ChannelPriority) -> ChannelConfig {
        self.priority = priority;
        self
    }
}

/// The priority of a data channel (W3C `RTCPriorityType`, RFC 8831 §6.4): the DCEP open
/// message carries it as 128, 256, 512 or 1024 (RFC 8832 §5.1: higher is more important),
/// and the SCTP stream scheduler serves channels by it ([`ChannelScheduler`]). With the
/// default weighted fair queueing, a channel of one level gets twice the bytes of one a
/// level lower while both have data queued.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ChannelPriority {
    /// `very-low` (DCEP 128).
    VeryLow,
    /// `low` (DCEP 256), the default.
    #[default]
    Low,
    /// `medium` (DCEP 512).
    Medium,
    /// `high` (DCEP 1024).
    High,
}

impl ChannelPriority {
    /// The DCEP priority value: 128, 256, 512 or 1024.
    pub fn dcep_value(self) -> u16 {
        match self {
            ChannelPriority::VeryLow => 128,
            ChannelPriority::Low => 256,
            ChannelPriority::Medium => 512,
            ChannelPriority::High => 1024,
        }
    }

    /// The level of a DCEP priority value a peer sent: the nearest of the four (geometric
    /// midpoints: up to 191 very-low, 192..=383 low, 384..=767 medium, from 768 high); 0,
    /// which some stacks send when the application set none, is low.
    pub fn from_dcep_value(v: u16) -> ChannelPriority {
        match v {
            0 => ChannelPriority::Low,
            1..=191 => ChannelPriority::VeryLow,
            192..=383 => ChannelPriority::Low,
            384..=767 => ChannelPriority::Medium,
            _ => ChannelPriority::High,
        }
    }
}

/// The SCTP stream scheduler of a peer's data channels (RFC 8260 §3,
/// [`RtcConfig::set_sctp_scheduler`]): which channel the next chunk of queued data comes
/// from. Retransmissions always go first; with message interleaving (I-DATA, negotiated with
/// browsers and pion) the unit is a chunk, otherwise a whole message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ChannelScheduler {
    /// Messages in the order they were queued, across channels (§3.1).
    FirstComeFirstServed,
    /// Channels with queued data take turns, one unit each (§3.2).
    RoundRobin,
    /// Round robin where each packet is filled from one channel (§3.3).
    RoundRobinPerPacket,
    /// The channels of the highest [`ChannelPriority`] first, round robin among equals;
    /// lower ones only when those have nothing queued (§3.4).
    Priority,
    /// Every channel with queued data gets the same share of bytes (§3.5).
    FairCapacity,
    /// Shares of bytes in proportion to the channels' DCEP priority values (§3.6): `medium`
    /// gets twice what `low` gets. The default (RFC 8831 §6.4 asks for priorities to be
    /// honoured this way).
    #[default]
    WeightedFairQueueing,
}

impl ChannelScheduler {
    pub(crate) fn to_sctp(self) -> akio_sctp::Scheduler {
        match self {
            ChannelScheduler::FirstComeFirstServed => akio_sctp::Scheduler::FirstComeFirstServed,
            ChannelScheduler::RoundRobin => akio_sctp::Scheduler::RoundRobin,
            ChannelScheduler::RoundRobinPerPacket => akio_sctp::Scheduler::RoundRobinPerPacket,
            ChannelScheduler::Priority => akio_sctp::Scheduler::Priority,
            ChannelScheduler::FairCapacity => akio_sctp::Scheduler::FairCapacity,
            ChannelScheduler::WeightedFairQueueing => akio_sctp::Scheduler::WeightedFairQueueing,
        }
    }
}

// ---- media ----

/// Audio or video.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MediaKind {
    /// Audio.
    Audio,
    /// Video.
    Video,
}

impl MediaKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            MediaKind::Audio => "audio",
            MediaKind::Video => "video",
        }
    }
}

/// The direction of a media line, from this side.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Neither sends.
    Inactive,
    /// This side only receives.
    RecvOnly,
    /// This side only sends.
    SendOnly,
    /// Both ways.
    SendRecv,
}

impl Direction {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Direction::Inactive => "inactive",
            Direction::RecvOnly => "recvonly",
            Direction::SendOnly => "sendonly",
            Direction::SendRecv => "sendrecv",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Direction> {
        Some(match s {
            "inactive" => Direction::Inactive,
            "recvonly" => Direction::RecvOnly,
            "sendonly" => Direction::SendOnly,
            "sendrecv" => Direction::SendRecv,
            _ => return None,
        })
    }

    /// The direction seen from the other side.
    pub(crate) fn reverse(self) -> Direction {
        match self {
            Direction::RecvOnly => Direction::SendOnly,
            Direction::SendOnly => Direction::RecvOnly,
            d => d,
        }
    }

    pub(crate) fn sends(self) -> bool {
        matches!(self, Direction::SendOnly | Direction::SendRecv)
    }

    pub(crate) fn receives(self) -> bool {
        matches!(self, Direction::RecvOnly | Direction::SendRecv)
    }

    /// Both `self` and `o` allow it.
    pub(crate) fn intersect(self, o: Direction) -> Direction {
        match (self.sends() && o.sends(), self.receives() && o.receives()) {
            (true, true) => Direction::SendRecv,
            (true, false) => Direction::SendOnly,
            (false, true) => Direction::RecvOnly,
            (false, false) => Direction::Inactive,
        }
    }
}

/// A media codec.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Codec {
    /// Opus.
    Opus,
    /// G.711 µ-law.
    Pcmu,
    /// G.711 A-law.
    Pcma,
    /// G.722.
    G722,
    /// H.264.
    H264,
    /// H.265.
    H265,
    /// VP8.
    Vp8,
    /// VP9.
    Vp9,
    /// AV1.
    Av1,
}

impl Codec {
    pub(crate) const ALL: [Codec; 9] = [
        Codec::Opus,
        Codec::Pcmu,
        Codec::Pcma,
        Codec::G722,
        Codec::H264,
        Codec::H265,
        Codec::Vp8,
        Codec::Vp9,
        Codec::Av1,
    ];

    /// The `a=rtpmap` encoding name.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Codec::Opus => "opus",
            Codec::Pcmu => "PCMU",
            Codec::Pcma => "PCMA",
            Codec::G722 => "G722",
            Codec::H264 => "H264",
            Codec::H265 => "H265",
            Codec::Vp8 => "VP8",
            Codec::Vp9 => "VP9",
            Codec::Av1 => "AV1",
        }
    }

    pub(crate) fn from_name(s: &str) -> Option<Codec> {
        Codec::ALL
            .into_iter()
            .find(|c| c.name().eq_ignore_ascii_case(s))
            .or_else(|| s.eq_ignore_ascii_case("AV1X").then_some(Codec::Av1))
    }

    /// Audio or video: which media section of another peer a packet of this codec goes to
    /// (an SFU forwarding RTP, [`Peer::write_rtp`](crate::Peer::write_rtp)).
    #[must_use]
    pub fn kind(self) -> MediaKind {
        match self {
            Codec::Opus | Codec::Pcmu | Codec::Pcma | Codec::G722 => MediaKind::Audio,
            _ => MediaKind::Video,
        }
    }

    pub(crate) fn rtp(self) -> akio_rtp::codec::CodecKind {
        use akio_rtp::codec::CodecKind as K;
        match self {
            Codec::Opus => K::Opus,
            Codec::Pcmu => K::Pcmu,
            Codec::Pcma => K::Pcma,
            Codec::G722 => K::G722,
            Codec::H264 => K::H264,
            Codec::H265 => K::H265,
            Codec::Vp8 => K::Vp8,
            Codec::Vp9 => K::Vp9,
            Codec::Av1 => K::Av1,
        }
    }
}

/// A clock rate, in Hz.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Frequency(NonZeroU32);

impl Frequency {
    /// 90 kHz, the RTP clock of video.
    pub const NINETY_KHZ: Frequency = Frequency(NonZeroU32::new(90_000).expect("non-zero"));
    /// 48 kHz, the RTP clock of Opus.
    pub const FORTY_EIGHT_KHZ: Frequency = Frequency(NonZeroU32::new(48_000).expect("non-zero"));
    /// 8 kHz, the RTP clock of G.711 and G.722.
    pub const EIGHT_KHZ: Frequency = Frequency(NonZeroU32::new(8_000).expect("non-zero"));

    /// `hz`, unless it is zero.
    pub fn new(hz: u32) -> Option<Frequency> {
        NonZeroU32::new(hz).map(Frequency)
    }

    /// The rate in Hz.
    pub fn get(self) -> u32 {
        self.0.get()
    }
}

/// A media timestamp: ticks of a clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MediaTime {
    ticks: u64,
    rate: Frequency,
}

impl MediaTime {
    /// `ticks` of a `rate` clock.
    pub fn new(ticks: u64, rate: Frequency) -> MediaTime {
        MediaTime { ticks, rate }
    }

    /// The ticks.
    pub fn ticks(self) -> u64 {
        self.ticks
    }

    /// The clock rate.
    pub fn rate(self) -> Frequency {
        self.rate
    }

    /// The time as a duration since the clock's origin.
    pub fn as_duration(self) -> Duration {
        let hz = u64::from(self.rate.get());
        let secs = self.ticks / hz;
        let rem = self.ticks % hz;
        Duration::from_secs(secs) + Duration::from_nanos(rem * 1_000_000_000 / hz)
    }

    /// The ticks in another clock.
    pub(crate) fn ticks_at(self, rate: u32) -> u64 {
        if rate == self.rate.get() {
            return self.ticks;
        }
        (u128::from(self.ticks) * u128::from(rate) / u128::from(self.rate.get())) as u64
    }
}

/// A keyframe request from the remote receiver.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyframeRequestKind {
    /// Picture Loss Indication.
    Pli,
    /// Full Intra Request.
    Fir,
}

/// The remote peer asks for a keyframe on a media line.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyframeRequest {
    /// The media line.
    pub mid: Mid,
    /// The simulcast layer, if any.
    pub rid: Option<String>,
    /// PLI or FIR.
    pub kind: KeyframeRequestKind,
}

/// A media line was added (by the remote offer or ours).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct MediaAdded {
    /// The media line.
    pub mid: Mid,
    /// Audio or video.
    pub kind: MediaKind,
    /// Its direction, from this side.
    pub direction: Direction,
}

/// A depacketized media sample (a frame).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct MediaData {
    /// The media line.
    pub mid: Mid,
    /// The payload type.
    pub pt: Pt,
    /// The simulcast layer, if any.
    pub rid: Option<String>,
    /// The codec, when it is one of [`Codec`].
    pub codec: Option<Codec>,
    /// RTP time of the sample, in the codec's clock.
    pub time: MediaTime,
    /// When its first packet arrived.
    pub network_time: Instant,
    /// No packets are missing since the previous sample.
    pub contiguous: bool,
    /// When to play the sample: set for audio received through the jitter buffer
    /// ([`RtcConfig::set_audio_jitter_buffer`]), which hands samples out at this instant (or
    /// at once, for one that came after it but before the next sample went out), and for
    /// video through the playout buffer ([`RtcConfig::set_video_playout_buffer`]: at this
    /// instant, or at once for a frame complete after it); `None` otherwise.
    pub playout_time: Option<Instant>,
    /// The sample.
    pub data: Arc<[u8]>,
}

/// A received RTP packet (RTP mode, [`RtcConfig::set_rtp_mode`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RtpPacket {
    /// Extended (64-bit, rollover-corrected) sequence number.
    pub seq_no: u64,
    /// Synchronization source.
    pub ssrc: u32,
    /// Payload type.
    pub pt: Pt,
    /// The marker bit (end of a frame for video).
    pub marker: bool,
    /// The RTP timestamp as sent.
    pub rtp_time: u32,
    /// Extended media time.
    pub time: MediaTime,
    /// When the packet arrived.
    pub received: Instant,
    /// The payload.
    pub payload: Arc<[u8]>,
    /// The media section the packet arrived on.
    pub mid: Mid,
    /// The simulcast encoding (RID) of its stream, once a packet of the stream carried it.
    pub rid: Option<String>,
    /// The codec of its payload type.
    pub codec: Option<Codec>,
    /// The header extensions it carried that `akio-rtp` knows: audio level, video
    /// orientation, transmission offset, playout delay, abs-send-time and the transport-wide
    /// sequence number (the MID and RIDs are in [`mid`](Self::mid) and [`rid`](Self::rid)).
    /// [`Peer::write_rtp`](crate::Peer::write_rtp) forwards the first four.
    pub extensions: akio_rtp::ExtensionValues,
}

// ---- ICE ----

/// The ICE connection state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum IceConnectionState {
    /// Waiting for candidates.
    New,
    /// Checking candidate pairs.
    Checking,
    /// A working pair was found; checks may continue.
    Connected,
    /// Checks are done.
    Completed,
    /// Connectivity was lost (consent freshness failed).
    Disconnected,
    /// Connectivity stayed lost for the failed timeout of
    /// [`RtcConfig::set_ice_timeouts`]; only reported with that setting.
    Failed,
}

impl IceConnectionState {
    pub(crate) fn from_ice(s: akio_ice::IceState) -> IceConnectionState {
        use akio_ice::IceState as S;
        match s {
            S::New => IceConnectionState::New,
            S::Checking => IceConnectionState::Checking,
            S::Connected => IceConnectionState::Connected,
            S::Completed => IceConnectionState::Completed,
            S::Disconnected | S::Failed => IceConnectionState::Disconnected,
        }
    }
}

/// An ICE candidate: UDP, or TCP ([`Endpoint::listen_tcp`](crate::Endpoint::listen_tcp) adds a
/// passive one; parsed remote TCP candidates are kept as they are).
#[derive(Clone, PartialEq, Eq)]
pub struct Candidate(pub(crate) akio_ice::Candidate);

fn check_addr(addr: SocketAddr) -> Result<(), Error> {
    if addr.ip().is_unspecified() || addr.port() == 0 {
        return Err(Error::InvalidCandidate(format!(
            "{addr}: unspecified address or port"
        )));
    }
    Ok(())
}

impl Candidate {
    /// A host candidate: an address of a local socket.
    pub fn host(addr: SocketAddr) -> Result<Candidate, Error> {
        check_addr(addr)?;
        Ok(Candidate(akio_ice::Candidate::host(addr)))
    }

    /// A server-reflexive candidate: `addr` as a STUN server saw the local socket `base`.
    pub fn server_reflexive(addr: SocketAddr, base: SocketAddr) -> Result<Candidate, Error> {
        check_addr(addr)?;
        Ok(Candidate(akio_ice::Candidate::server_reflexive(addr, base)))
    }

    /// A relayed candidate: `addr` allocated on a TURN server for the local socket `base`.
    pub fn relayed(addr: SocketAddr, base: SocketAddr) -> Result<Candidate, Error> {
        check_addr(addr)?;
        Ok(Candidate(akio_ice::Candidate::relayed(addr, base)))
    }

    /// Parses an SDP candidate (`candidate:...`, with or without `a=`).
    pub fn parse(sdp: &str) -> Result<Candidate, Error> {
        let s = sdp.trim();
        let s = s.strip_prefix("a=").unwrap_or(s);
        akio_ice::Candidate::parse(s)
            .map(Candidate)
            .map_err(|e| Error::Sdp(e.to_string()))
    }

    /// The candidate's address.
    pub fn addr(&self) -> SocketAddr {
        self.0.addr()
    }

    /// The SDP form (`candidate:...`).
    pub fn to_sdp(&self) -> String {
        self.0.to_sdp()
    }

    /// The type as the SDP writes it: `"host"`, `"srflx"`, `"prflx"` or `"relay"`.
    pub fn kind(&self) -> &'static str {
        self.0.kind().as_str()
    }

    /// `"udp"`, or `"tcp"` for an ICE-TCP candidate (a relayed candidate is UDP whatever
    /// the transport to its TURN server).
    pub fn transport(&self) -> &'static str {
        if self.0.tcp_type().is_some() {
            "tcp"
        } else {
            "udp"
        }
    }
}

impl fmt::Debug for Candidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Candidate({})", self.to_sdp())
    }
}

// ---- events ----

/// Events without a dedicated [`PeerHandler`](crate::PeerHandler) callback.
#[derive(Debug)]
#[non_exhaustive]
pub enum Event {
    /// The channel's send buffer drained below its low mark: [`Peer::send`](crate::Peer::send)
    /// accepts data again.
    ChannelBufferedAmountLow(ChannelId),
    /// Anything else the WebRTC stack reports (statistics, bandwidth estimates, sender
    /// reports ...). Its `Debug` output describes it; the details are not part of the stable
    /// API.
    Other(OtherEvent),
}

/// An event without a stable representation; see [`Event::Other`].
pub struct OtherEvent(pub(crate) Box<Other>);

impl fmt::Debug for OtherEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

/// The events behind [`OtherEvent`] (crate-private: their shape is not promised).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Other {
    /// The send-side bandwidth estimate changed (bits per second).
    EgressBitrateEstimate(u64),
    /// Periodic statistics ([`RtcConfig::set_stats_interval`]).
    PeerStats {
        bytes_sent: u64,
        bytes_received: u64,
        packets_sent: u64,
        packets_received: u64,
        rtt_ms: Option<u64>,
        /// Round-trip time measured as a receiver (RTCP XR DLRR).
        xr_rtt_ms: Option<u64>,
        /// FEC packets sent.
        fec_sent: u64,
        /// FEC packets received.
        fec_received: u64,
        /// Media packets rebuilt from FEC.
        fec_recovered: u64,
        /// Media packets FEC rebuilt only in part, handed to the depacketizer (their frames
        /// are not contiguous).
        fec_partial: u64,
        /// Media packets the pacer dropped because its queue was full.
        paced_dropped: u64,
        /// Received RTP packets that arrived ECN-capable (ECT(0), ECT(1) or CE), and of them
        /// marked CE (reported in RFC 8888 feedback).
        ecn_ect_received: u64,
        ecn_ce_received: u64,
        /// Sent packets the remote's RFC 8888 feedback reports marked CE.
        ecn_ce_reported: u64,
        /// RFC 8888 congestion control feedback is in use instead of transport-wide feedback.
        ccfb: bool,
        /// The DTLS version of the connection (`None` before it is up).
        dtls: Option<&'static str>,
        /// RTP packets received with cryptex (RFC 9335) encrypted headers.
        cryptex_received: u64,
        /// Packets received as redundancy in Opus RED that stood in for a lost one.
        red_recovered: u64,
        /// Keyframe requests (PLI or FIR) sent because a received video frame could not be
        /// decoded after a gap (ADR-092 update).
        keyframes_requested: u64,
        /// Sent packets the remote receivers' XR loss RLE blocks report received and lost,
        /// and their duplicate RLE blocks duplicated (RFC 3611 §4.1, §4.2).
        xr_received: u64,
        xr_lost: u64,
        xr_duplicated: u64,
        /// RTP and RTCP share ICE component 1 (`false`: RTCP on component 2, ADR-058).
        rtcp_mux: bool,
        /// RTP packets sent ECN-capable, and paths on which marking stopped (ADR-077).
        ecn_marked_sent: u64,
        ecn_failures: u64,
        /// The ECN state of the (primary transport's) path: "off", "testing", "capable",
        /// "verifying" (RFC 6679's "ice" initiation, ADR-086) or "failed".
        ecn_state: &'static str,
        /// Times media without ICE latched onto a new source address (ADR-077).
        latched: u64,
        /// Without BUNDLE: how the remote numbers transport-wide sequence numbers ("unknown",
        /// "shared", "per-transport"; `None` with BUNDLE).
        twcc_spaces: Option<&'static str>,
    },
    /// A sender report arrived for a received stream.
    SenderReport {
        mid: Mid,
        ssrc: u32,
        ntp_time: u64,
        rtp_time: u32,
    },
    /// The remote's selected ICE pair changed.
    IcePair {
        local: SocketAddr,
        remote: SocketAddr,
    },
    /// The remote receivers' TMMBR bounding set limits a sent stream (bits per second;
    /// `None`: no limit any more).
    MaxBitrateRequest {
        mid: Mid,
        ssrc: u32,
        bitrate: Option<u64>,
    },
    /// The remote sender acknowledged a TMMBR with this bounding set (bits per second per
    /// owner SSRC).
    MaxBitrateNotification { ssrc: u32, entries: Vec<(u32, u64)> },
    /// A remote receiver's RTCP XR receipt blocks (RFC 3611 §4.1-4.3) about a stream this
    /// side sends: the sequence numbers they cover (thinned ones left out), how many of
    /// those arrived, were lost or came more than once, and the receipt times reported.
    XrReceipts {
        mid: Mid,
        /// The sent SSRC reported on.
        ssrc: u32,
        /// The reporting receiver.
        reporter: u32,
        received: u64,
        lost: u64,
        duplicated: u64,
        receipt_times: u64,
    },
    /// A remote receiver's RTCP XR VoIP metrics (RFC 3611 §4.7) about a stream this side
    /// sends; [`VoipMetrics::quality`](akio_rtp::VoipMetrics::quality) decodes the delay,
    /// level, score and jitter buffer fields.
    VoipMetrics {
        mid: Mid,
        reporter: u32,
        metrics: akio_rtp::VoipMetrics,
    },
    /// A remote receiver's REMB (draft-alvestrand-rmcat-remb): the most it wants the streams
    /// it names sent at (bits per second).
    RemoteBitrateEstimate { bitrate: u64, ssrcs: Vec<u32> },
    /// The SDES items (RFC 3550 §6.5) a remote source sends, when they first arrive or
    /// change.
    SourceDescription {
        ssrc: u32,
        items: Vec<akio_rtp::SdesItem>,
    },
}

// ---- configuration ----

/// The settings behind [`RtcConfig`].
#[derive(Clone, Debug)]
pub(crate) struct ConfigInner {
    pub(crate) codecs: Vec<Codec>,
    pub(crate) rtp_mode: bool,
    pub(crate) stats_interval: Option<Duration>,
    pub(crate) bwe: Option<u64>,
    pub(crate) reorder_audio: usize,
    pub(crate) reorder_video: usize,
    pub(crate) sctp_max_buffered: usize,
    /// The SCTP stream scheduler of the data channels.
    pub(crate) sctp_scheduler: ChannelScheduler,
    pub(crate) fec: Option<FecMechanism>,
    pub(crate) fec_min: u8,
    pub(crate) fec_max: u8,
    pub(crate) ccfb: bool,
    pub(crate) xr: bool,
    pub(crate) tmmbr: bool,
    pub(crate) ice_renomination: bool,
    pub(crate) ice_aggressive: bool,
    /// DTLS 1.3 offered (with DTLS 1.2 as the fallback).
    pub(crate) dtls13: bool,
    /// Cryptex (RFC 9335) offered and accepted.
    pub(crate) cryptex: bool,
    /// RFC 6904 encrypted header extensions offered and accepted.
    pub(crate) encrypt_ext: bool,
    /// Opus RED (RFC 2198): `None` off, else the redundant blocks sent (0..=2).
    pub(crate) opus_red: Option<u8>,
    /// SDES-SRTP (RFC 4568) offered and accepted instead of DTLS-SRTP.
    pub(crate) sdes: bool,
    /// What offers this side makes say about RTP/RTCP multiplexing.
    pub(crate) rtcp_mux: RtcpMuxPolicy,
    /// SDES: the MKI length of our offered keys (0: none).
    pub(crate) sdes_mki: u8,
    /// DTLS-SRTP: the MKI length offered in `use_srtp` (0: none; ADR-082).
    pub(crate) dtls_mki: u8,
    /// ICE runs (else plain `c=` / port transports).
    pub(crate) ice: bool,
    /// BUNDLE in our offers and answers.
    pub(crate) bundle: BundlePolicy,
    /// RTCP XR report blocks about received streams offered and accepted (RFC 3611 §5.1).
    pub(crate) xr_blocks: XrBlocks,
    /// ULPFEC: the level-0 protection length (RFC 5109 §5), `None` for whole packets.
    pub(crate) ulpfec_level0: Option<usize>,
    /// Bounds of the bandwidth estimate (bits per second).
    pub(crate) bwe_bounds: (u64, u64),
    /// Media is paced while the estimator runs (ADR-073).
    pub(crate) pacing: bool,
    /// Padding the pacer sends while it has no media (bits per second, at most the estimate).
    pub(crate) padding_rate: u64,
    /// The FEC packet masks of groups of up to 12 packets.
    pub(crate) fec_mask: akio_rtp::fec::FecMaskType,
    /// RED (RFC 2198) on audio lines of codecs other than Opus: the redundant blocks sent.
    pub(crate) audio_red: Option<u8>,
    /// ECN marking of sent RTP (ADR-077).
    pub(crate) ecn: EcnMarking,
    /// How a path starts marking (ADR-086).
    pub(crate) ecn_init: EcnInitiation,
    /// Latching plain media onto the address it comes from (ADR-077).
    pub(crate) latching: Latching,
    /// The audio jitter buffer (ADR-087): `None` off.
    pub(crate) jitter: Option<akio_rtp::PlayoutDelay>,
    /// The video playout buffer (ADR-092): `None` off.
    pub(crate) video_playout: Option<akio_rtp::PlayoutDelay>,
    /// A keyframe request when received video cannot be decoded (ADR-092 update).
    pub(crate) keyframe_on_loss: bool,
    /// The E-model's delay sensitivity class for the XR VoIP metrics (ADR-092).
    pub(crate) delay_sensitivity: akio_rtp::DelaySensitivity,
    /// RFC 6263 keepalives without ICE (ADR-086); zero: none.
    pub(crate) keepalive: Duration,
    /// ICE consent: `(disconnected, failed)` timeouts (ADR-187); `None`: the agent's 30 s,
    /// Disconnected only.
    pub(crate) ice_timeouts: Option<(Duration, Duration)>,
}

impl Default for ConfigInner {
    fn default() -> Self {
        ConfigInner {
            codecs: vec![
                Codec::Opus,
                Codec::Pcmu,
                Codec::Pcma,
                Codec::Vp8,
                Codec::H264,
                Codec::Vp9,
                Codec::Av1,
            ],
            rtp_mode: false,
            stats_interval: None,
            bwe: None,
            reorder_audio: 15,
            reorder_video: 30,
            sctp_max_buffered: 1 << 20,
            sctp_scheduler: ChannelScheduler::WeightedFairQueueing,
            fec: None,
            fec_min: 0,
            fec_max: 128,
            ccfb: false,
            xr: false,
            tmmbr: false,
            ice_renomination: false,
            ice_aggressive: false,
            dtls13: true,
            cryptex: false,
            encrypt_ext: false,
            opus_red: None,
            sdes: false,
            rtcp_mux: RtcpMuxPolicy::Require,
            sdes_mki: 0,
            dtls_mki: 0,
            ice: true,
            bundle: BundlePolicy::Balanced,
            xr_blocks: XrBlocks::NONE,
            ulpfec_level0: None,
            bwe_bounds: (akio_rtp::DEFAULT_MIN_BITRATE, akio_rtp::DEFAULT_MAX_BITRATE),
            pacing: true,
            padding_rate: 0,
            fec_mask: akio_rtp::fec::FecMaskType::Random,
            audio_red: None,
            ecn: EcnMarking::Off,
            ecn_init: EcnInitiation::Probe,
            latching: Latching::Off,
            jitter: None,
            video_playout: None,
            keyframe_on_loss: true,
            delay_sensitivity: akio_rtp::DelaySensitivity::Default,
            keepalive: Duration::ZERO,
            ice_timeouts: None,
        }
    }
}

/// The configuration of each peer: codecs, RTP mode, bandwidth estimation, statistics ...
/// Start from [`rtc_config`](crate::rtc_config).
pub struct RtcConfig(pub(crate) ConfigInner);

impl fmt::Debug for RtcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RtcConfig")
            .field("codecs", &self.0.codecs)
            .field("rtp_mode", &self.0.rtp_mode)
            .field("stats_interval", &self.0.stats_interval)
            .field("fec", &self.0.fec)
            .field("ccfb", &self.0.ccfb)
            .field("rtcp_xr", &self.0.xr)
            .field("tmmbr", &self.0.tmmbr)
            .field("ice_renomination", &self.0.ice_renomination)
            .field("ice_timeouts", &self.0.ice_timeouts)
            .field("ice_aggressive_nomination", &self.0.ice_aggressive)
            .field("dtls13", &self.0.dtls13)
            .field("cryptex", &self.0.cryptex)
            .field("encrypted_header_extensions", &self.0.encrypt_ext)
            .field("opus_red", &self.0.opus_red)
            .field("sdes_srtp", &self.0.sdes)
            .field("dtls_srtp_mki", &self.0.dtls_mki)
            .field("rtcp_mux", &self.0.rtcp_mux)
            .field("rtcp_xr_blocks", &self.0.xr_blocks)
            .field("ulpfec_level0", &self.0.ulpfec_level0)
            .field("bwe_bounds", &self.0.bwe_bounds)
            .field("pacing", &self.0.pacing)
            .field("padding_rate", &self.0.padding_rate)
            .field("fec_mask", &self.0.fec_mask)
            .field("audio_red", &self.0.audio_red)
            .field("audio_jitter_buffer", &self.0.jitter)
            .field("video_playout_buffer", &self.0.video_playout)
            .field("keyframe_on_loss", &self.0.keyframe_on_loss)
            .field("voip_delay_sensitivity", &self.0.delay_sensitivity)
            .finish_non_exhaustive()
    }
}

macro_rules! codec_switch {
    ($(#[$doc:meta] $name:ident => $codec:expr;)*) => {
        $(
            #[$doc]
            #[must_use]
            pub fn $name(self, enabled: bool) -> Self {
                self.switch($codec, enabled)
            }
        )*
    };
}

impl RtcConfig {
    fn switch(mut self, c: Codec, on: bool) -> Self {
        self.0.codecs.retain(|x| *x != c);
        if on {
            self.0.codecs.push(c);
        }
        self
    }

    /// Removes every codec (then enable the ones wanted).
    #[must_use]
    pub fn clear_codecs(mut self) -> Self {
        self.0.codecs.clear();
        self
    }

    codec_switch! {
        /// Offers or accepts Opus.
        enable_opus => Codec::Opus;
        /// Offers or accepts G.711 µ-law.
        enable_pcmu => Codec::Pcmu;
        /// Offers or accepts G.711 A-law.
        enable_pcma => Codec::Pcma;
        /// Offers or accepts VP8.
        enable_vp8 => Codec::Vp8;
        /// Offers or accepts VP9.
        enable_vp9 => Codec::Vp9;
        /// Offers or accepts H.264.
        enable_h264 => Codec::H264;
        /// Offers or accepts H.265.
        enable_h265 => Codec::H265;
        /// Offers or accepts AV1.
        enable_av1 => Codec::Av1;
    }

    /// Delivers received RTP packets ([`PeerHandler::on_rtp`](crate::PeerHandler::on_rtp))
    /// instead of depacketized samples.
    #[must_use]
    pub fn set_rtp_mode(mut self, enabled: bool) -> Self {
        self.0.rtp_mode = enabled;
        self
    }

    /// How often statistics events are produced (`None`, the default, never).
    #[must_use]
    pub fn set_stats_interval(mut self, interval: Option<Duration>) -> Self {
        self.0.stats_interval = interval;
        self
    }

    /// Enables send-side bandwidth estimation, starting from `initial_bps` (bits per second).
    #[must_use]
    pub fn enable_bwe(mut self, initial_bps: Option<u64>) -> Self {
        self.0.bwe = Some(initial_bps.unwrap_or(300_000));
        self
    }

    /// Bounds of the bandwidth estimate in bits per second (defaults 30 kbps and 20 Mbps);
    /// [`Peer::set_bitrate_bounds`](crate::Peer::set_bitrate_bounds) changes them on a
    /// running peer (a raised maximum is probed at once).
    #[must_use]
    pub fn set_bwe_bounds(mut self, min_bps: u64, max_bps: u64) -> Self {
        self.0.bwe_bounds = (min_bps.min(max_bps), max_bps.max(min_bps));
        self
    }

    /// Pacing of sent media while the bandwidth estimator runs ([`enable_bwe`](Self::enable_bwe);
    /// default on): video, FEC and retransmissions leave at 2.5 times the estimate with a
    /// burst allowance of 40 ms, retransmissions first; audio is never delayed. Without the
    /// estimator nothing is paced.
    #[must_use]
    pub fn enable_pacing(mut self, enabled: bool) -> Self {
        self.0.pacing = enabled;
        self
    }

    /// Padding the pacer sends while it has no media to send, in bits per second (at most the
    /// estimate; default 0): RTX copies of recent media (or padding-only packets) that keep
    /// the estimate measured while the encoder sends little. Only while pacing.
    #[must_use]
    pub fn set_padding_rate(mut self, bps: u64) -> Self {
        self.0.padding_rate = bps;
        self
    }

    /// The FEC packet masks of groups of up to 12 packets: libwebrtc's random-loss tables
    /// (the default, what Chrome uses) or its bursty-loss tables.
    #[must_use]
    pub fn set_fec_mask(mut self, mask: FecMask) -> Self {
        self.0.fec_mask = match mask {
            FecMask::Random => akio_rtp::fec::FecMaskType::Random,
            FecMask::Bursty => akio_rtp::fec::FecMaskType::Bursty,
        };
        self
    }

    /// RED (RFC 2198) on audio lines for codecs other than Opus (PCMU, PCMA, G.722, ...):
    /// offers and accepts `red/<clock>` for them (Opus has
    /// [`enable_opus_red`](Self::enable_opus_red)) and sends `redundancy` earlier packets
    /// (0..=2) in each one; received RED is always taken apart. `None` (the default): off.
    #[must_use]
    pub fn enable_audio_red(mut self, redundancy: Option<u8>) -> Self {
        self.0.audio_red = redundancy.map(|n| n.min(2));
        self
    }

    /// A jitter buffer for received audio (ADR-087; frame mode only, see
    /// [`set_rtp_mode`](Self::set_rtp_mode)): each received audio stream's frames are handed
    /// out in sequence order at their playout instants ([`MediaData::playout_time`]) instead
    /// of as soon as they arrive. The delay adapts to the measured jitter within `delay`'s
    /// bounds ([`akio_rtp::PlayoutDelay::adaptive`], or fixed); a missing frame is given up
    /// when a later one is due (the later one then has `contiguous = false`), and a packet
    /// arriving after that is discarded. Its delay and discards fill the jitter buffer and
    /// discard fields of the RTCP XR VoIP metrics this side sends
    /// ([`enable_rtcp_xr_blocks`](Self::enable_rtcp_xr_blocks)), unless the application
    /// gives its own ([`Peer::set_voip_quality`](crate::Peer::set_voip_quality));
    /// [`Peer::jitter_buffer_stats`](crate::Peer::jitter_buffer_stats) reads its counters.
    /// Replaces [`set_reordering_size`](Self::set_reordering_size)'s wait for audio. `None`
    /// (the default): off, audio frames go out as they arrive.
    #[must_use]
    pub fn set_audio_jitter_buffer(mut self, delay: Option<akio_rtp::PlayoutDelay>) -> Self {
        self.0.jitter = delay;
        self
    }

    /// A playout buffer for received video (ADR-092; frame mode only, see
    /// [`set_rtp_mode`](Self::set_rtp_mode)): the complete frames of each received video
    /// stream are handed out in order at their playout instants ([`MediaData::playout_time`])
    /// instead of as soon as the frame assembler completes them, so frames that arrive
    /// unevenly are shown evenly ([`akio_rtp::VideoPlayout`]).
    ///
    /// - The delay adapts within `delay`'s bounds ([`akio_rtp::PlayoutDelay::adaptive`], or
    ///   fixed) to the 95th percentile of the frames' delay plus what the largest recent
    ///   frame takes over an average one (from frame sizes), to the latest keyframes' delay,
    ///   and, while frames needed retransmission in the last 10 s on a line with NACK, to one
    ///   round trip more.
    /// - A frame completed after its playout instant goes out at once, not discarded (later
    ///   frames are predicted from it).
    /// - At most [`akio_rtp::VIDEO_PLAYOUT_MAX_FRAMES`] frames and
    ///   [`akio_rtp::VIDEO_PLAYOUT_MAX_BYTES`] bytes per stream: when full, the frames
    ///   before a buffered keyframe are dropped, or, with none, the oldest, and the sender is
    ///   asked for a keyframe ([`set_keyframe_on_loss`](Self::set_keyframe_on_loss)).
    ///
    /// - A missing packet is given up when the frame waiting behind it is due, but at least a
    ///   round trip (with NACK), the target delay or 10 ms after the wait began
    ///   ([`akio_rtp::VideoPlayout::hole_deadline`]); the frame assembler's count
    ///   ([`set_reordering_size`](Self::set_reordering_size)) is then raised to at least
    ///   1024 packets and only bounds it.
    ///
    /// [`Peer::video_playout_stats`](crate::Peer::video_playout_stats) reads its counters.
    /// `None` (the default): off, frames go out as soon as they are complete.
    #[must_use]
    pub fn set_video_playout_buffer(mut self, delay: Option<akio_rtp::PlayoutDelay>) -> Self {
        self.0.video_playout = delay;
        self
    }

    /// Whether to ask the sender for a keyframe when received video cannot be decoded
    /// (ADR-092 update; frame mode): a frame after a given-up packet (`contiguous = false`),
    /// or with a packet rebuilt only in part, that is not a keyframe, and the video playout
    /// buffer's overflow without a keyframe to resume from.
    ///
    /// - The request is a PLI on a line with `nack pli`, otherwise a FIR on a line with
    ///   `ccm fir`, otherwise none.
    /// - One goes out when the need starts. It stays outstanding until a keyframe comes out
    ///   or `max(RTT, 200 ms)` passes; an undecodable frame after that sends the next. A
    ///   request of the application's ([`Peer::request_keyframe`](crate::Peer::request_keyframe))
    ///   counts as outstanding too.
    /// - The periodic statistics count them (`keyframes_requested`).
    ///
    /// `true` (the default), as browsers do; `false` leaves it to the application, which still
    /// sees `contiguous = false`.
    #[must_use]
    pub fn set_keyframe_on_loss(mut self, on: bool) -> Self {
        self.0.keyframe_on_loss = on;
        self
    }

    /// The delay sensitivity class (ITU-T G.107 / G.107.2 Table 1) of the E-model that rates
    /// received audio for the RTCP XR VoIP metrics ([`akio_rtp::DelaySensitivity`]; the
    /// default class, as those Recommendations require for telephony and for unknown
    /// users). A model the application gives
    /// ([`Peer::set_voip_quality`](crate::Peer::set_voip_quality)) keeps its own class.
    #[must_use]
    pub fn set_voip_delay_sensitivity(mut self, class: akio_rtp::DelaySensitivity) -> Self {
        self.0.delay_sensitivity = class;
        self
    }

    /// Packets held to reorder audio (default 15) and video (default 30): a missing packet is
    /// given up once more arrived after it. With the video playout buffer
    /// ([`set_video_playout_buffer`](Self::set_video_playout_buffer)) video packets are given
    /// up at a playout deadline instead, and the video count is at least 1024.
    #[must_use]
    pub fn set_reordering_size(mut self, audio: usize, video: usize) -> Self {
        self.0.reorder_audio = audio.max(1);
        self.0.reorder_video = video.max(1);
        self
    }

    /// Bytes a data channel may buffer before [`Peer::send`](crate::Peer::send) refuses more.
    #[must_use]
    pub fn set_sctp_max_buffered_amount(mut self, bytes: usize) -> Self {
        self.0.sctp_max_buffered = bytes;
        self
    }

    /// The SCTP stream scheduler of the data channels (RFC 8260 §3): how the channels with
    /// data queued share the association, by their [`ChannelPriority`]
    /// ([`ChannelConfig::priority`], [`Peer::set_channel_priority`](crate::Peer::set_channel_priority)).
    /// Default [`ChannelScheduler::WeightedFairQueueing`].
    #[must_use]
    pub fn set_sctp_scheduler(mut self, scheduler: ChannelScheduler) -> Self {
        self.0.sctp_scheduler = scheduler;
        self
    }

    /// Forward error correction on video lines (`None`, the default, offers and accepts
    /// none). [`FecMechanism::FlexFec`] negotiates `flexfec-03` with an
    /// `a=ssrc-group:FEC-FR` FEC stream, [`FecMechanism::Ulpfec`] negotiates `red` (with its
    /// RTX) and `ulpfec`, [`FecMechanism::Red`] `red` alone (video in RED, no FEC); received
    /// FEC repairs lost packets before the jitter buffer and NACK, and sent video is protected
    /// as libwebrtc protects it (its mask tables and protection policy, see
    /// [`set_fec_protection`](Self::set_fec_protection)). On a simulcast line each encoding is
    /// protected on its own: ULPFEC in the encoding's RED stream (as Chrome sends it), or a
    /// FlexFEC stream per encoding that is not signaled (RID simulcast names no SSRCs) but
    /// carries the MID and the RID it repairs, so only this stack's peers use it.
    #[must_use]
    pub fn enable_fec(mut self, mechanism: Option<FecMechanism>) -> Self {
        self.0.fec = mechanism;
        self
    }

    /// Bounds of the FEC protection factor, in FEC packets per 256 media packets (at least
    /// one FEC packet protects each group while the factor is not 0). Within them the
    /// factors (of delta and key frames) follow libwebrtc's policy (ADR-073): the code rate of
    /// its table for the loss the remote receiver reports (the maximum of the last 10 s) and
    /// the bits per frame; when the receiver NACKs, none on delta frames below 20 ms of RTT,
    /// groups over more frames as the RTT grows, and none for small frames below 200 ms.
    /// Defaults: 0 and 128 (at most 50 % overhead).
    #[must_use]
    pub fn set_fec_protection(mut self, min: u8, max: u8) -> Self {
        self.0.fec_min = min.min(max);
        self.0.fec_max = max.max(min);
        self
    }

    /// RTP congestion control feedback (RFC 8888): offers and accepts `a=rtcp-fb:* ack
    /// ccfb`. Once negotiated, received media is acknowledged with RFC 8888 feedback instead
    /// of transport-wide feedback, and the bandwidth estimator ([`enable_bwe`](Self::enable_bwe))
    /// runs on the feedback of that kind. Default off.
    #[must_use]
    pub fn enable_ccfb(mut self, enabled: bool) -> Self {
        self.0.ccfb = enabled;
        self
    }

    /// RTCP extended reports for a receiver's round-trip time (RFC 3611): offers and accepts
    /// `a=rtcp-xr:rcvr-rtt=all` (and libwebrtc's `rrtr` feedback on video); once negotiated
    /// the receiver reports carry a receiver reference time, the sender's DLRR answer gives
    /// the RTT that paces NACKs even on lines that send nothing. A received reference time
    /// is always answered. Default off.
    #[must_use]
    pub fn enable_rtcp_xr(mut self, enabled: bool) -> Self {
        self.0.xr = enabled;
        self
    }

    /// TMMBR / TMMBN (RFC 5104): offers and accepts `a=rtcp-fb:<pt> ccm tmmbr` on video.
    /// Received requests are always answered with a TMMBN and cap the bandwidth estimate;
    /// [`Peer::request_max_bitrate`](crate::Peer::request_max_bitrate) sends them. Default
    /// off.
    #[must_use]
    pub fn enable_tmmbr(mut self, enabled: bool) -> Self {
        self.0.tmmbr = enabled;
        self
    }

    /// ICE renomination (draft-thatcher-ice-renomination): advertises
    /// `a=ice-options:trickle renomination`; when the remote advertises it too and this peer
    /// is controlling (the offerer, or against an ICE-lite remote), checks of better pairs go
    /// on after nomination and a better pair that works later is nominated again (STUN
    /// NOMINATION attribute), e.g. one made of a candidate trickled late. A controlled peer
    /// always follows the highest NOMINATION value it receives. Default off.
    #[must_use]
    pub fn enable_ice_renomination(mut self, enabled: bool) -> Self {
        self.0.ice_renomination = enabled;
        self
    }

    /// ICE aggressive nomination (RFC 5245 §8.1.1.2) when this peer is controlling: every
    /// connectivity check carries USE-CANDIDATE, the first pair that works is used at once
    /// and the best one that works in the end replaces it (on both sides). Peers expecting
    /// RFC 5245 agents may want it; a controlled peer always selects the best nominated pair.
    /// Default off (regular nomination, RFC 8445).
    #[must_use]
    pub fn enable_ice_aggressive_nomination(mut self, enabled: bool) -> Self {
        self.0.ice_aggressive = enabled;
        self
    }

    /// DTLS 1.3 (RFC 9147) for the DTLS-SRTP handshake: a client sends a DTLS 1.3 ClientHello
    /// that DTLS 1.2 servers answer with DTLS 1.2, a server picks DTLS 1.3 when the client
    /// offers it and DTLS 1.2 otherwise. Nothing changes in SDP (the version is negotiated in
    /// the handshake; Chrome 157 negotiates DTLS 1.3 in either role). Default on; `false`
    /// speaks DTLS 1.2 only.
    #[must_use]
    pub fn enable_dtls13(mut self, enabled: bool) -> Self {
        self.0.dtls13 = enabled;
        self
    }

    /// Cryptex (RFC 9335): offers `a=cryptex` and accepts it in a remote offer. Once both
    /// sides signaled it, every sent RTP packet with header extensions or CSRCs has them
    /// encrypted (`0xC0DE` / `0xC2DE`); received packets are decrypted either way. Chrome 157
    /// offers it with `rtpHeaderEncryptionPolicy` (behind
    /// `--enable-experimental-web-platform-features`). Default off.
    #[must_use]
    pub fn enable_cryptex(mut self, enabled: bool) -> Self {
        self.0.cryptex = enabled;
        self
    }

    /// RFC 6904 encrypted header extensions: offers the audio level extension (RFC 6464) also
    /// as `urn:ietf:params:rtp-hdrext:encrypt`, and answers an offer's encrypted variant of
    /// any extension with that variant. Negotiated extensions so marked have their values
    /// encrypted in SRTP (on packets not sent with cryptex). Browsers do not offer it.
    /// Default off.
    #[must_use]
    pub fn enable_encrypted_header_extensions(mut self, enabled: bool) -> Self {
        self.0.encrypt_ext = enabled;
        self
    }

    /// Opus RED (RFC 2198, `red/48000/2` with `fmtp <red> <opus>/<opus>`), offered after Opus
    /// as Chrome does and accepted when offered. `None` (the default) negotiates no RED.
    /// With `Some(n)`, received RED is split: a redundant copy of a lost packet stands in for
    /// it (duplicates are dropped); sent Opus goes in RED with up to `n` (at most 2) earlier
    /// packets as redundancy, or plain with `Some(0)`. Chrome sends RED whenever it is
    /// negotiated.
    #[must_use]
    pub fn enable_opus_red(mut self, redundancy: Option<u8>) -> Self {
        self.0.opus_red = redundancy.map(|n| n.min(2));
        self
    }

    /// SDP security descriptions for SRTP (SDES, RFC 4568), for peers without DTLS-SRTP such
    /// as SIP gateways. When on, offers are SDES ones: media sections `RTP/SAVPF` with one
    /// `a=crypto` line per suite (AEAD-AES-256-GCM, AEAD-AES-128-GCM, AES-256-CM and
    /// AES-128-CM with HMAC-SHA1-80, AES-128-CM with HMAC-SHA1-32, each with its own random
    /// key) and no `a=fingerprint`; and a remote offer in that form (`RTP/SAVP` or
    /// `RTP/SAVPF` with `a=crypto`) is answered with the first line it can use and a key of
    /// this side's. The SRTP contexts are keyed from the SDP, so the keys are only as secret
    /// as the signalling channel. Lines with MKIs (and several master keys) are taken, and the
    /// answer's key then has an MKI of the same length ([`set_sdes_mki_length`](Self::set_sdes_mki_length)
    /// for our offers); session parameters other than the window size hint are not. Data
    /// channels next to SDES media run over DTLS in their own section (`a=fingerprint` there
    /// only; the DTLS keys are not used for SRTP). Without ICE ([`enable_ice`](Self::enable_ice),
    /// or a remote SDP without `a=ice-ufrag`), media goes to the `c=` address and `m=` port.
    /// DTLS-SRTP offers are answered with DTLS-SRTP either way, so browsers never see
    /// `a=crypto`. Default off.
    #[must_use]
    pub fn enable_sdes_srtp(mut self, enabled: bool) -> Self {
        self.0.sdes = enabled;
        self
    }

    /// The MKI length (RFC 3711 §3.1, RFC 4568 `|<value>:<length>`) of the SDES keys our
    /// offers carry: 0 (the default) for none, else 1..=128 bytes (larger values are clamped);
    /// for gateways that want an MKI in every packet. Answers follow the offer's length.
    #[must_use]
    pub fn set_sdes_mki_length(mut self, len: u8) -> Self {
        self.0.sdes_mki = len.min(128);
        self
    }

    /// SRTP Master Key Identifiers with DTLS-SRTP (RFC 5764 §4.1.3, ADR-082): 0 (the
    /// default) for none, else 1..=128 bytes (larger values are clamped). As the DTLS client
    /// this side offers an MKI of that length in `use_srtp` (its value counts the handshakes
    /// of the session, so the keys of a later one are told apart); as the server it agrees to
    /// the client's MKI, whatever its length. When both agree, every SRTP and SRTCP packet
    /// carries the MKI, both ways; a remote that does not answers with an empty one and SRTP
    /// runs without (browsers do).
    #[must_use]
    pub fn set_dtls_srtp_mki_length(mut self, len: u8) -> Self {
        self.0.dtls_mki = len.min(128);
        self
    }

    /// Whether ICE runs (default `true`). Without ICE, for SIP endpoints and other RTP stacks
    /// that do not do it: our descriptions carry no `a=ice-ufrag`, `a=ice-pwd` or candidates
    /// but the address and port of the first host candidate (and `a=rtcp` with component 2's
    /// without rtcp-mux), and media goes to the address and port of the remote description
    /// (`c=` and `m=`, RTCP to `a=rtcp` or the next port without rtcp-mux) as soon as it
    /// arrives, with no connectivity checks or consent freshness. A remote description
    /// without ICE attributes is taken that way whatever this says. Meant for SDES-SRTP
    /// ([`enable_sdes_srtp`](Self::enable_sdes_srtp)) and DTLS-SRTP toward peers on a known
    /// address; nothing finds a path through NATs.
    #[must_use]
    pub fn enable_ice(mut self, enabled: bool) -> Self {
        self.0.ice = enabled;
        self
    }

    /// Whether the media sections and data channels of a session share one transport
    /// (BUNDLE, RFC 9143) or each has its own ICE agent, DTLS association and SRTP keys
    /// ([`BundlePolicy`]). Remote offers without BUNDLE are answered with a transport per
    /// section whatever this says, and so is an answer that leaves BUNDLE out.
    #[must_use]
    pub fn set_bundle_policy(mut self, policy: BundlePolicy) -> Self {
        self.0.bundle = policy;
        self
    }

    /// ECN-capable RTP (RFC 6679, ADR-077 / ADR-082): sent RTP packets carry ECT(0)
    /// ([`EcnMarking::Ect0`], classic ECN) or ECT(1) ([`EcnMarking::Ect1`], L4S, RFC 9331) once
    /// a path has shown that marks get through. It needs feedback that reports the codepoints:
    /// RFC 8888 ([`enable_ccfb`](Self::enable_ccfb), negotiated by both sides), or RFC 6679's
    /// own (`a=ecn-capable-rtp`, the RTCP ECN feedback message and the XR ECN summary, offered
    /// and answered whenever this is on, used by remotes that answer them); and the bandwidth
    /// estimator ([`enable_bwe`](Self::enable_bwe)). Without them nothing is marked. A path
    /// starts with one RTP packet in four marked, marks every one once ten marked packets are
    /// reported with their mark, and stops marking for good (until the path changes) when a
    /// mark is reported cleared or changed, or marked packets are lost where unmarked ones are
    /// not. CE marks on ECT(0) count as loss; on ECT(1) the estimator responds scalably (to the
    /// smoothed fraction of marks) and the pacer sends smoothly. RTCP, STUN, DTLS and SCTP are
    /// never marked. Linux and macOS UDP sockets carry the codepoint (unless `AKIO_UDP_ECN=0`),
    /// as do datagrams to a TURN server over UDP (which copies it); paths over ICE-TCP or TURN
    /// over TCP / TLS do not mark. Default [`EcnMarking::Off`].
    #[must_use]
    pub fn set_ecn_marking(mut self, marking: EcnMarking) -> Self {
        self.0.ecn = marking;
        self
    }

    /// How a path starts marking ECN ([`set_ecn_marking`](Self::set_ecn_marking)), ADR-086.
    /// [`EcnInitiation::Probe`] (the default) marks a fraction of the packets until feedback
    /// shows the marks arrive (RFC 6679's "rtp" initiation), or, toward a remote that
    /// negotiated RFC 6679's "ice" initiation, waits for an ECN-marked STUN check to come back
    /// confirmed. [`EcnInitiation::LeapOfFaith`] marks every RTP packet from the start (RFC 6679
    /// §7.2.3, for paths known to carry ECN) and is offered first as `leap`; failure detection
    /// runs as usual. A remote that offers only `leap` is answered with it either way.
    #[must_use]
    pub fn set_ecn_initiation(mut self, init: EcnInitiation) -> Self {
        self.0.ecn_init = init;
        self
    }

    /// Latching media without ICE ([`enable_ice(false)`](Self::enable_ice), or a remote
    /// description without ICE) onto the address it really comes from (symmetric RTP,
    /// "comedia", RFC 7362), for remotes behind NATs whose SDP names an address they cannot
    /// be reached at: an RTP or RTCP packet that authenticates under the transport's SRTP
    /// keys moves the transport's pair (per component) to its source, as [`Latching`] allows.
    /// Datagrams from unknown sources are only tried for authentication. With DTLS-SRTP the
    /// handshake latches first (ADR-082): this side answers `actpass` with `passive`, a
    /// ClientHello from an unknown source gets a stateless cookie exchange, and one with a
    /// valid cookie moves RTP's pair there until the handshake completes with the SDP
    /// fingerprint (or fails, closes or takes over 4 s, which moves it back); RTCP's own
    /// handshake without rtcp-mux latches the same way. When this side must be the DTLS
    /// client (the remote said `passive`), a datagram from an unknown source (the remote's
    /// keepalive, see [`set_plain_keepalive`](Self::set_plain_keepalive)) starts a handshake
    /// toward it tentatively, held to the same fingerprint (ADR-086). Default
    /// [`Latching::Off`]: media goes to and comes from the description's addresses only.
    #[must_use]
    pub fn set_latching(mut self, latching: Latching) -> Self {
        self.0.latching = latching;
        self
    }

    /// Keepalives for media without ICE (RFC 6263, ADR-086): a STUN Binding Indication on
    /// each component's path as soon as it exists, then every `every`. They keep NAT bindings
    /// open through silence (RFC 6263 asks for one at least every 15 s), and let a remote that
    /// latches and must start the DTLS handshake (this side answered or offered `passive`)
    /// learn where this side is behind a NAT. Peers that do not expect them drop them (an ICE
    /// agent ignores indications). `Duration::ZERO` (the default) sends none.
    #[must_use]
    pub fn set_plain_keepalive(mut self, every: Duration) -> Self {
        self.0.keepalive = every;
        self
    }

    /// How long the remote may stay silent on ICE (no consent: no valid check for an ICE-lite
    /// peer, no check answered for a full agent, RFC 7675) before the peer reports
    /// [`IceConnectionState::Disconnected`], and before it reports
    /// [`IceConnectionState::Failed`] (ADR-187), as a browser's `disconnected` and `failed`
    /// ICE states. Consent coming back before `failed` returns it to `Connected`. With
    /// `failed` past `disconnected`, the server or endpoint that closes peers on loss of
    /// consent ([`RtcServer::close_on_disconnect`](crate::RtcServer::close_on_disconnect),
    /// the default) closes the peer at `Failed` instead of at `Disconnected`; with `failed`
    /// at or below `disconnected` there is no `Failed` and the peer closes at `Disconnected`,
    /// as without this setting (30 s). `disconnected` is at least 1 s; a full agent checks
    /// consent at least three times within it (every 5 s, or more often), and the remote must
    /// check more often than that too (browsers do every few seconds; an `Endpoint` peer every
    /// 5 s unless its own configuration sets this). Applies to peers made with this
    /// configuration.
    #[must_use]
    pub fn set_ice_timeouts(mut self, disconnected: Duration, failed: Duration) -> Self {
        let d = disconnected.max(Duration::from_secs(1));
        self.0.ice_timeouts = Some((d, failed));
        self
    }

    /// RTP/RTCP multiplexing (RFC 5761) in the offers this peer makes (ADR-058). The default,
    /// [`RtcpMuxPolicy::Require`], offers `a=rtcp-mux` alone, as browsers do. With the
    /// others, and an [`Endpoint`](crate::Endpoint) with an RTCP socket
    /// ([`Endpoint::bind_rtcp`](crate::Endpoint::bind_rtcp)), offers also carry `a=rtcp` and
    /// candidates of ICE component 2, for peers that send RTCP on a port of its own (SIP
    /// endpoints, older RTP stacks): [`RtcpMuxPolicy::Negotiate`] lets the answer choose,
    /// [`RtcpMuxPolicy::Off`] leaves `a=rtcp-mux` out. Remote offers are answered whatever
    /// this says: with rtcp-mux when they offer it, with RTCP on component 2 when they do not
    /// and the endpoint has an RTCP socket. A session without rtcp-mux has one media section
    /// and no data channels (there is no BUNDLE without rtcp-mux, RFC 8843 §9.1).
    #[must_use]
    pub fn set_rtcp_mux_policy(mut self, policy: RtcpMuxPolicy) -> Self {
        self.0.rtcp_mux = policy;
        self
    }

    /// RTCP XR blocks about received streams (RFC 3611): offers and accepts the
    /// `a=rtcp-xr` formats of `blocks` (`pkt-loss-rle`, `pkt-dup-rle`, `pkt-rcpt-times`,
    /// `voip-metrics`). A block is sent when both sides list it: once a second, per received
    /// stream, about the sequence numbers since the previous report (thinned to fit a
    /// datagram), VoIP metrics on audio lines only, with the loss and burst fields measured,
    /// the round-trip time known, R / MOS-LQ / MOS-CQ estimated with the E-model for the
    /// received codec and its concealment in the receiver configuration; what only the
    /// application knows (levels, echo, its jitter buffer) comes from
    /// [`Peer::set_voip_quality`](crate::Peer::set_voip_quality), else it is sent as
    /// unavailable. Received blocks of these kinds are reported as events. Independent of
    /// [`enable_rtcp_xr`](Self::enable_rtcp_xr) (receiver reference times). Default none.
    #[must_use]
    pub fn enable_rtcp_xr_blocks(mut self, blocks: XrBlocks) -> Self {
        self.0.xr_blocks = blocks;
        self
    }

    /// ULPFEC unequal protection (RFC 5109 §5) on sent video where ULPFEC is negotiated
    /// ([`FecMechanism::Ulpfec`]): with `Some(l0)`, the FEC packets of a frame protect the
    /// first `l0` bytes of each packet (and the headers), and the last one also carries a
    /// level 1 over the rest of every packet once: a single loss per frame is repaired whole
    /// for about `m * l0 + longest - l0` repair bytes instead of `m * longest`. Only for
    /// receivers that implement levels (this stack): libwebrtc (Chrome) reads level 0 alone
    /// and rebuilds longer packets wrongly. `None` (the default) protects whole packets.
    #[must_use]
    pub fn set_ulpfec_level0(mut self, l0: Option<usize>) -> Self {
        self.0.ulpfec_level0 = l0;
        self
    }
}

/// What offers say about RTP/RTCP multiplexing ([`RtcConfig::set_rtcp_mux_policy`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RtcpMuxPolicy {
    /// `a=rtcp-mux` only: RTP and RTCP share ICE component 1 (browsers, the default).
    #[default]
    Require,
    /// `a=rtcp-mux` and `a=rtcp` with component-2 candidates: the answer decides.
    Negotiate,
    /// `a=rtcp` with component-2 candidates, no `a=rtcp-mux`: RTCP on its own port.
    Off,
}

/// Whether a session's sections share one transport (BUNDLE, RFC 9143) or each has its own
/// ([`RtcConfig::set_bundle_policy`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BundlePolicy {
    /// Offers group every section in `a=group:BUNDLE` (one ICE agent, DTLS association and
    /// pair of SRTP contexts), as browsers do; an answer without the group gives each section
    /// its own transport (the offered sections share our credentials and candidates, as a
    /// browser's offer does). Answers accept BUNDLE when offered. The default.
    #[default]
    Balanced,
    /// No BUNDLE: our offers give every section its own ICE credentials (and our candidates),
    /// DTLS association and SRTP keys, and our answers refuse an offered BUNDLE group (RFC
    /// 9143 §7.3.3), for peers that do not support it (browsers with
    /// `bundlePolicy: "max-compat"` accept that). The remote must reach each transport at an
    /// address of its own (as every such peer does: an ICE agent per section).
    Disabled,
}

/// ECN marking of sent RTP ([`RtcConfig::set_ecn_marking`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EcnMarking {
    /// Not ECN-capable (the default).
    #[default]
    Off,
    /// ECT(0): classic ECN (RFC 3168, RFC 6679's default).
    Ect0,
    /// ECT(1): L4S (RFC 9331), as libwebrtc marks.
    Ect1,
}

/// How a path starts marking ECN ([`RtcConfig::set_ecn_initiation`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EcnInitiation {
    /// Mark a fraction of the RTP packets until feedback shows the marks arrive (or, with
    /// RFC 6679's "ice" initiation negotiated, until an ECN-marked STUN check does). The
    /// default.
    #[default]
    Probe,
    /// Mark every RTP packet from the start (RFC 6679 §7.2.3 "leap of faith"): for paths known
    /// to carry ECN. Failure detection still ends marking on a path that clears, re-marks or
    /// drops the marks.
    LeapOfFaith,
}

/// How media without ICE follows the address it comes from ([`RtcConfig::set_latching`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Latching {
    /// The description's addresses only (the default).
    #[default]
    Off,
    /// The source of the first authenticated packet (per component), for good.
    Once,
    /// The first authenticated source, then another one once the latched source has sent
    /// nothing authenticated for the given time (NAT rebinding); `Duration::ZERO` follows
    /// every authenticated packet from a new source.
    Rebind(Duration),
}

/// A set of RTCP XR report blocks ([`RtcConfig::enable_rtcp_xr_blocks`]); combine with `|`.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct XrBlocks(u8);

impl XrBlocks {
    /// No block.
    pub const NONE: XrBlocks = XrBlocks(0);
    /// Loss RLE (RFC 3611 §4.1, `pkt-loss-rle`).
    pub const LOSS_RLE: XrBlocks = XrBlocks(1);
    /// Duplicate RLE (§4.2, `pkt-dup-rle`).
    pub const DUPLICATE_RLE: XrBlocks = XrBlocks(2);
    /// Packet receipt times (§4.3, `pkt-rcpt-times`).
    pub const RECEIPT_TIMES: XrBlocks = XrBlocks(4);
    /// VoIP metrics (§4.7, `voip-metrics`).
    pub const VOIP_METRICS: XrBlocks = XrBlocks(8);
    /// Every block above.
    pub const ALL: XrBlocks = XrBlocks(15);

    /// Whether every block of `other` is in this set.
    #[must_use]
    pub fn contains(self, other: XrBlocks) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether the set is empty.
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The `a=rtcp-xr` formats (RFC 3611 §5.1) of the set, in RFC order.
    pub(crate) fn sdp_formats(self) -> impl Iterator<Item = &'static str> {
        XR_FORMATS
            .iter()
            .filter(move |(b, _)| self.contains(*b))
            .map(|(_, f)| *f)
    }

    /// The blocks named in `a=rtcp-xr` values (formats with parameters, such as
    /// `pkt-loss-rle=400`, count; unknown formats are ignored).
    pub(crate) fn from_sdp<'a>(values: impl Iterator<Item = &'a str>) -> XrBlocks {
        let mut out = XrBlocks::NONE;
        for v in values {
            for f in v.split_ascii_whitespace() {
                let name = f.split('=').next().unwrap_or("");
                if let Some((b, _)) = XR_FORMATS.iter().find(|(_, n)| *n == name) {
                    out = out | *b;
                }
            }
        }
        out
    }
}

const XR_FORMATS: [(XrBlocks, &str); 4] = [
    (XrBlocks::LOSS_RLE, "pkt-loss-rle"),
    (XrBlocks::DUPLICATE_RLE, "pkt-dup-rle"),
    (XrBlocks::RECEIPT_TIMES, "pkt-rcpt-times"),
    (XrBlocks::VOIP_METRICS, "voip-metrics"),
];

impl std::ops::BitOr for XrBlocks {
    type Output = XrBlocks;
    fn bitor(self, rhs: XrBlocks) -> XrBlocks {
        XrBlocks(self.0 | rhs.0)
    }
}

impl std::ops::BitAnd for XrBlocks {
    type Output = XrBlocks;
    fn bitand(self, rhs: XrBlocks) -> XrBlocks {
        XrBlocks(self.0 & rhs.0)
    }
}

impl fmt::Debug for XrBlocks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.sdp_formats()).finish()
    }
}

/// A forward error correction scheme for video ([`RtcConfig::enable_fec`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FecMechanism {
    /// FlexFEC as libwebrtc sends it (`flexfec-03`): a separate FEC stream signaled with
    /// `a=ssrc-group:FEC-FR`. Chrome needs the field trials `WebRTC-FlexFEC-03-Advertised`
    /// (to offer it) and `WebRTC-FlexFEC-03` (to send it).
    FlexFec,
    /// ULPFEC (RFC 5109) carried in RED (RFC 2198) on the media stream; browsers offer it
    /// by default.
    Ulpfec,
    /// RED (RFC 2198) without FEC: `red` (with its RTX) and no `ulpfec`; video goes out in
    /// RED, received RED is taken apart.
    Red,
}

/// The FEC packet masks of groups of up to 12 packets ([`RtcConfig::set_fec_mask`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FecMask {
    /// libwebrtc's tables for random losses (the default).
    #[default]
    Random,
    /// libwebrtc's tables for bursts of consecutive losses.
    Bursty,
}

/// One change requested through [`SdpChanges`].
#[derive(Debug, Clone)]
pub(crate) enum Change {
    AddChannel(ChannelId, ChannelConfig),
    AddMedia {
        mid: Mid,
        kind: MediaKind,
        dir: Direction,
        stream_id: Option<String>,
        track_id: Option<String>,
        /// Simulcast RIDs (empty: no simulcast).
        rids: Vec<String>,
    },
    SetDirection(Mid, Direction),
    StopMedia(Mid),
    IceRestart(bool),
}

/// The pending change set behind [`SdpChanges`].
#[derive(Debug)]
pub(crate) struct Changes<'b> {
    pub(crate) next_channel: usize,
    pub(crate) next_mid: usize,
    pub(crate) ops: Vec<Change>,
    pub(crate) _rtc: PhantomData<&'b ()>,
}

/// Changes to a session, made in the closure of `create_offer` or
/// [`Peer::renegotiate`](crate::Peer::renegotiate): add media lines and data channels, change
/// directions, restart ICE.
pub struct SdpChanges<'a, 'b>(pub(crate) &'a mut Changes<'b>);

impl fmt::Debug for SdpChanges<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SdpChanges")
            .field("has_changes", &self.has_changes())
            .finish()
    }
}

/// An SDP token (RFC 4566 §9): non-empty ASCII excluding space, control characters and
/// the token delimiters. Used for the msid stream and track identifiers so they cannot
/// inject attribute lines.
pub(crate) fn valid_sdp_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii()
                && !b.is_ascii_control()
                && !b.is_ascii_whitespace()
                && !matches!(
                    b,
                    b'(' | b')'
                        | b'<'
                        | b'>'
                        | b'@'
                        | b','
                        | b';'
                        | b':'
                        | b'\\'
                        | b'"'
                        | b'/'
                        | b'['
                        | b']'
                        | b'?'
                        | b'='
                        | b'{'
                        | b'}'
                )
        })
}

fn clean_sdp_token(id: Option<String>) -> Option<String> {
    id.filter(|s| valid_sdp_token(s))
}

impl SdpChanges<'_, '_> {
    /// Adds a reliable, ordered data channel.
    pub fn add_channel(&mut self, label: impl Into<String>) -> ChannelId {
        self.add_channel_with_config(&ChannelConfig::new(label))
    }

    /// Adds a data channel configured by `cfg`.
    pub fn add_channel_with_config(&mut self, cfg: &ChannelConfig) -> ChannelId {
        let id = ChannelId(self.0.next_channel);
        self.0.next_channel += 1;
        self.0.ops.push(Change::AddChannel(id, cfg.clone()));
        id
    }

    /// Adds a media line; `stream_id` and `track_id` go into its `a=msid`.
    pub fn add_media(
        &mut self,
        kind: MediaKind,
        dir: Direction,
        stream_id: Option<String>,
        track_id: Option<String>,
    ) -> Mid {
        let mid = Mid::new(&self.0.next_mid.to_string());
        self.0.next_mid += 1;
        self.0.ops.push(Change::AddMedia {
            mid,
            kind,
            dir,
            stream_id: clean_sdp_token(stream_id),
            track_id: clean_sdp_token(track_id),
            rids: Vec::new(),
        });
        mid
    }

    /// Adds a media line that sends simulcast (RFC 8853): one RTP stream per RID in `rids`
    /// (highest quality first, as browsers order them; 1 to 8 RIDs of letters, digits, `-`
    /// and `_`, at most 16 characters each), identified by the RTP stream id header extension
    /// and each with its own RTX stream. The offer lists them with `a=rid:<id> send` and
    /// `a=simulcast:send`; the answer's `a=simulcast:recv` decides which are sent (only the
    /// first when it has none). Write each encoding's samples with
    /// [`Peer::write_simulcast`](crate::Peer::write_simulcast). `dir` must send.
    pub fn add_simulcast_media(
        &mut self,
        kind: MediaKind,
        dir: Direction,
        rids: &[&str],
        stream_id: Option<String>,
        track_id: Option<String>,
    ) -> Result<Mid, Error> {
        if !dir.sends() {
            return Err(Error::Sdp("simulcast needs a sending direction".into()));
        }
        if rids.is_empty() || rids.len() > crate::rtc::MAX_SIMULCAST {
            return Err(Error::Sdp("simulcast needs 1 to 8 RIDs".into()));
        }
        for (i, r) in rids.iter().enumerate() {
            if !crate::rtc::valid_rid(r) || rids[..i].contains(r) {
                return Err(Error::Sdp(format!("bad or repeated RID {r:?}")));
            }
        }
        if stream_id.as_deref().is_some_and(|s| !valid_sdp_token(s))
            || track_id.as_deref().is_some_and(|s| !valid_sdp_token(s))
        {
            return Err(Error::Sdp("bad stream or track identifier".into()));
        }
        let mid = Mid::new(&self.0.next_mid.to_string());
        self.0.next_mid += 1;
        self.0.ops.push(Change::AddMedia {
            mid,
            kind,
            dir,
            stream_id,
            track_id,
            rids: rids.iter().map(|r| (*r).to_owned()).collect(),
        });
        Ok(mid)
    }

    /// Changes the direction of a media line.
    pub fn set_direction(&mut self, mid: Mid, dir: Direction) {
        self.0.ops.push(Change::SetDirection(mid, dir));
    }

    /// Stops a media line.
    pub fn stop_media(&mut self, mid: Mid) {
        self.0.ops.push(Change::StopMedia(mid));
    }

    /// Restarts ICE with new credentials.
    pub fn ice_restart(&mut self, keep_local_candidates: bool) {
        self.0.ops.push(Change::IceRestart(keep_local_candidates));
    }

    /// Whether anything was changed.
    pub fn has_changes(&self) -> bool {
        !self.0.ops.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_time_and_frequency() {
        let t = MediaTime::new(96_000, Frequency::FORTY_EIGHT_KHZ);
        assert_eq!(t.as_duration(), Duration::from_secs(2));
        assert_eq!((t.ticks(), t.rate().get()), (96_000, 48_000));
        assert_eq!(t.ticks_at(90_000), 180_000);
        assert_eq!(
            MediaTime::new(45_000, Frequency::NINETY_KHZ).as_duration(),
            Duration::from_millis(500)
        );
        assert!(Frequency::new(0).is_none());
        assert_eq!(Frequency::new(8000), Some(Frequency::EIGHT_KHZ));
    }

    #[test]
    fn ids_and_codecs() {
        let m = Mid::new("audio-0123456789-too-long");
        assert_eq!(m.as_str().len(), MID_MAX);
        assert!(Mid::new("a") < Mid::new("b"));
        assert_eq!(Mid::new("x").to_string(), "x");
        assert!(format!("{:?}", Mid::new("x")).starts_with("Mid("));
        let p = Pt::from(111);
        assert_eq!(u8::from(p), p.get());
        for c in Codec::ALL {
            assert_eq!(Codec::from_name(c.name()), Some(c));
        }
        assert_eq!(Codec::from_name("rtx"), None);
        assert_eq!(
            Direction::SendRecv.intersect(Direction::RecvOnly.reverse()),
            Direction::SendOnly
        );
        let cfg = ChannelConfig {
            reliability: Reliability::MaxPacketLifetime { lifetime: 5 },
            ..ChannelConfig::new("x")
        };
        assert_eq!(cfg.to_sctp().label, "x");
    }

    #[test]
    fn candidates() {
        let a: SocketAddr = "192.0.2.1:5000".parse().unwrap();
        let b: SocketAddr = "198.51.100.1:6000".parse().unwrap();
        let h = Candidate::host(a).unwrap();
        assert_eq!(h.addr(), a);
        let parsed = Candidate::parse(&format!("a={}", h.to_sdp())).unwrap();
        assert_eq!(parsed.addr(), a);
        assert!(format!("{h:?}").starts_with("Candidate(candidate:"));
        assert_eq!(Candidate::server_reflexive(b, a).unwrap().addr(), b);
        assert_eq!(Candidate::relayed(b, a).unwrap().addr(), b);
        assert!(Candidate::parse("nonsense").is_err());
        assert!(Candidate::host("0.0.0.0:1".parse().unwrap()).is_err());
    }

    #[test]
    fn rtc_config_switches() {
        let cfg = crate::rtc_config()
            .clear_codecs()
            .enable_opus(true)
            .enable_pcmu(true)
            .enable_pcma(false)
            .enable_vp8(true)
            .enable_vp9(false)
            .enable_h264(true)
            .enable_h265(false)
            .enable_av1(false)
            .set_rtp_mode(false)
            .set_stats_interval(Some(Duration::from_secs(1)))
            .enable_bwe(Some(1_000_000))
            .set_reordering_size(10, 20)
            .set_sctp_max_buffered_amount(1 << 20);
        assert!(format!("{cfg:?}").contains("rtp_mode"));
        assert!(cfg.0.keyframe_on_loss);
        let cfg = cfg.set_keyframe_on_loss(false);
        assert!(!cfg.0.keyframe_on_loss);
        assert_eq!(
            cfg.0.codecs,
            vec![Codec::Opus, Codec::Pcmu, Codec::Vp8, Codec::H264]
        );
        let mut ch = Changes {
            next_channel: 0,
            next_mid: 0,
            ops: Vec::new(),
            _rtc: PhantomData,
        };
        let mut api = SdpChanges(&mut ch);
        assert!(!api.has_changes());
        let mid = api.add_media(MediaKind::Audio, Direction::SendRecv, None, None);
        api.set_direction(mid, Direction::SendOnly);
        let c = api.add_channel("c");
        let d = api.add_channel_with_config(&ChannelConfig::new("d"));
        assert_ne!(c, d);
        assert!(api.has_changes());
        assert!(format!("{api:?}").contains("true"));
        api.ice_restart(true);
        api.stop_media(mid);
        assert_eq!(mid.as_str(), "0");
    }
}
