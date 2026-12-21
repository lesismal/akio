//! The sans-io peer connection: SDP offer/answer (JSEP), ICE ([`akio_ice`]), DTLS
//! ([`akio_dtls`]), SRTP ([`akio_srtp`]), RTP/RTCP ([`akio_rtp`]) and SCTP data channels
//! ([`akio_sctp`]) glued together. No I/O: datagrams come in through
//! [`Rtc::handle_receive`], time through [`Rtc::handle_timeout`]; datagrams to send, events
//! and the next deadline come out of [`Rtc::poll_output`].

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use akio_dtls::{Config as DtlsConfig, Connection, Event as DtlsEvent, Fingerprint, Identity};
use akio_dtls::{PeerVerifier, Role, Version as DtlsVersion};
use akio_ice::{Candidate as IceCandidate, Credentials, IceAgent, IceConfig, IceEvent};
use akio_rtp::codec::{FrameAssembler, Packetizer};
use akio_rtp::fec::{FecDecoder, FecEncoder, FecProtection, FecScheme};
use akio_rtp::{
    BandwidthEstimator, CcfbReceiver, CcfbSender, Extension, ExtensionMap, ExtensionValues,
    RecvStream, RrtrResponder, Rtcp, RtpHeader, SendStream, TmmbrHandler, TwccReceiver, TwccSender,
};
use akio_sctp::{Association, Config as SctpConfig, Event as SctpEvent};
use akio_srtp::{Context as Srtp, Profile};

use crate::sdp::{Attr, Media, Sdp};
use crate::types::{
    Change, Changes, ChannelConfig, ChannelId, ChannelPriority, Codec, ConfigInner, Direction,
    FecMechanism, IceConnectionState, KeyframeRequest, KeyframeRequestKind, MediaAdded, MediaData,
    MediaKind, MediaTime, Mid, Other, Pt, RtcpMuxPolicy, RtpPacket, XrBlocks,
};
use crate::{Frequency, fill_random};

/// RTP payload bytes per packet: an MTU of 1200 minus RTP header, extensions and SRTP tag.
const RTP_PAYLOAD_MTU: usize = 1100;
/// SCTP packet size inside a DTLS record.
const SCTP_MTU: usize = 1200;
/// Our `a=max-message-size`.
const MAX_MESSAGE_SIZE: usize = 262_144;
/// Data channels kept per session (local and peer-opened), the peers' as well as the app's.
const MAX_CHANNELS: usize = 256;
/// Longest DCEP label or sub-protocol accepted from a peer.
const MAX_CHANNEL_LABEL: usize = 1024;
/// SRTP packets kept for safe no-RTX NACK retransmissions (the original ciphertext, never
/// re-protected with the same index).
const MAX_PROTECTED_CACHE: usize = 1024;
/// Media lines one session keeps, across renegotiations (the most one SDP can carry).
const MAX_SESSION_MEDIA: usize = 64;
/// Received RTP streams tracked per peer (more SSRCs are ignored).
const MAX_RECV_STREAMS: usize = 64;
/// Received streams repaired by FEC per peer (one per simulcast encoding of a line with
/// ULPFEC): each decoder keeps up to 1024 recent packets (about 1.5 MB), so a peer holds at
/// most about 12 MB for it.
const MAX_FEC_DECODERS: usize = 8;
/// Our Opus RED payload type (Chrome's).
const OPUS_RED_PT: u8 = 63;
/// Our RED payload types (`red/8000`) for PCMU, PCMA and G.722 ([`RtcConfig::enable_audio_red`]).
const PCMU_RED_PT: u8 = 110;
const PCMA_RED_PT: u8 = 112;
const G722_RED_PT: u8 = 113;
/// RFC 6904: the URI an encrypted extension's `a=extmap` names before its own.
pub(crate) const ENCRYPT_URI: &str = "urn:ietf:params:rtp-hdrext:encrypt";
/// How often RTCP reports go out.
const RTCP_INTERVAL: Duration = Duration::from_millis(1000);

/// What [`Rtc::poll_output`] returns.
#[derive(Debug)]
pub(crate) enum Output {
    /// Call [`Rtc::handle_timeout`] then.
    Timeout(Instant),
    /// Send `2` from the local address `0` to `1` with ECN codepoint `3` (0: Not-ECT).
    Transmit(SocketAddr, SocketAddr, Vec<u8>, u8),
    /// Something happened.
    Event(RtcEvent),
}

/// The events of a peer.
#[derive(Debug)]
pub(crate) enum RtcEvent {
    IceState(IceConnectionState),
    Connected,
    ChannelOpen(ChannelId, String),
    ChannelData(ChannelId, Vec<u8>, bool),
    ChannelClose(ChannelId),
    BufferedLow(ChannelId),
    MediaAdded(MediaAdded),
    MediaData(MediaData),
    Rtp(RtpPacket),
    Keyframe(KeyframeRequest),
    Other(Other),
    /// The peer is gone (DTLS closed or failed); last event.
    Closed,
}

/// A refused operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RtcErr(pub(crate) String);

fn err(s: impl Into<String>) -> RtcErr {
    RtcErr(s.into())
}

fn is_link_local(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_link_local(),
        std::net::IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn random_u32() -> u32 {
    let mut b = [0u8; 4];
    fill_random(&mut b);
    u32::from_be_bytes(b)
}

fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    fill_random(&mut b);
    u64::from_be_bytes(b) >> 2
}

fn random_token(n: usize) -> String {
    const CH: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut b = vec![0u8; n];
    fill_random(&mut b);
    b.iter()
        .map(|x| char::from(CH[usize::from(*x) % CH.len()]))
        .collect()
}

/// `sha-256 AB:CD:...`
fn fingerprint_sdp(f: &Fingerprint) -> String {
    let mut s = String::from(f.algorithm().name());
    s.push(' ');
    for (i, b) in f.value().iter().enumerate() {
        if i > 0 {
            s.push(':');
        }
        let _ = write!(s, "{b:02X}");
    }
    s
}

// ---- codecs ----

/// A negotiated (or offered) payload type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CodecParams {
    pub(crate) codec: Codec,
    pub(crate) pt: u8,
    pub(crate) clock: u32,
    pub(crate) channels: Option<u8>,
    pub(crate) fmtp: String,
    pub(crate) rtx: Option<u8>,
    pub(crate) fb: Vec<String>,
}

const VIDEO_FB: [&str; 5] = ["goog-remb", "transport-cc", "ccm fir", "nack", "nack pli"];
const AUDIO_FB: [&str; 1] = ["transport-cc"];
/// RFC 8888 congestion control feedback.
pub(crate) const FB_CCFB: &str = "ack ccfb";
/// RFC 5104 TMMBR / TMMBN.
pub(crate) const FB_TMMBR: &str = "ccm tmmbr";
/// libwebrtc's flag for RTCP XR receiver reference times.
pub(crate) const FB_RRTR: &str = "rrtr";
/// RFC 6679 §6.2: the RTCP ECN feedback message.
pub(crate) const FB_ECN: &str = "nack ecn";

/// The RTCP feedback this configuration offers and accepts for `kind`.
fn our_fb(cfg: &ConfigInner, kind: MediaKind) -> Vec<&'static str> {
    let mut fb: Vec<&'static str> = if kind == MediaKind::Video {
        VIDEO_FB.to_vec()
    } else {
        AUDIO_FB.to_vec()
    };
    if cfg.ccfb {
        fb.push(FB_CCFB);
    }
    if cfg.ecn != crate::types::EcnMarking::Off {
        fb.push(FB_ECN);
    }
    if kind == MediaKind::Video {
        if cfg.tmmbr {
            fb.push(FB_TMMBR);
        }
        if cfg.xr {
            fb.push(FB_RRTR);
        }
    }
    fb
}

/// The FEC payload types of a video line (all `None`: no FEC).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct FecPts {
    pub(crate) red: Option<u8>,
    pub(crate) red_rtx: Option<u8>,
    pub(crate) ulpfec: Option<u8>,
    pub(crate) flexfec: Option<u8>,
}

impl FecPts {
    /// Our payload types for `mechanism` (on a simulcast line too: each encoding's FlexFEC
    /// stream is unsignaled, named by MID and its repaired RID).
    fn local(cfg: &ConfigInner, kind: MediaKind) -> FecPts {
        match (kind, cfg.fec) {
            (MediaKind::Video, Some(FecMechanism::Ulpfec)) => FecPts {
                red: Some(116),
                red_rtx: Some(117),
                ulpfec: Some(118),
                flexfec: None,
            },
            (MediaKind::Video, Some(FecMechanism::Red)) => FecPts {
                red: Some(116),
                red_rtx: Some(117),
                ulpfec: None,
                flexfec: None,
            },
            (MediaKind::Video, Some(FecMechanism::FlexFec)) => FecPts {
                flexfec: Some(115),
                ..FecPts::default()
            },
            _ => FecPts::default(),
        }
    }

    /// The payload types of a remote video section this configuration accepts.
    fn remote(cfg: &ConfigInner, m: &Media, kind: MediaKind) -> FecPts {
        if kind != MediaKind::Video {
            return FecPts::default();
        }
        let in_fmts = fmts_mask(m);
        let mut seen = [false; 256];
        let mut maps: Vec<(u8, String)> = Vec::new();
        for v in m.all("rtpmap") {
            let Some((pt, enc)) = v.split_once(' ') else {
                continue;
            };
            let (Ok(pt), Some((name, clock))) =
                (pt.trim().parse::<u8>(), enc.trim().split_once('/'))
            else {
                continue;
            };
            let idx = usize::from(pt);
            if seen[idx] || !in_fmts[idx] || clock.split('/').next() != Some("90000") {
                continue;
            }
            seen[idx] = true;
            maps.push((pt, name.to_ascii_lowercase()));
            if maps.len() >= 128 {
                break;
            }
        }
        let find = |n: &str| maps.iter().find(|(_, x)| x == n).map(|(p, _)| *p);
        match cfg.fec {
            Some(mech @ (FecMechanism::Ulpfec | FecMechanism::Red)) => {
                // RED alone (no `ulpfec`) carries the media without FEC.
                let Some(red) = find("red") else {
                    return FecPts::default();
                };
                let ulpfec = find("ulpfec").filter(|_| mech == FecMechanism::Ulpfec);
                // Index all `a=fmtp` lines whose `apt=<red>` once so RTX lookup is O(N).
                let mut apt_is_red = [false; 256];
                for v in m.all("fmtp") {
                    if let Some((p, rest)) = v.split_once(' ') {
                        if let Ok(pt) = p.trim().parse::<u8>() {
                            if fmtp_param(rest, "apt").and_then(|a| a.parse::<u8>().ok())
                                == Some(red)
                            {
                                apt_is_red[usize::from(pt)] = true;
                            }
                        }
                    }
                }
                let red_rtx = maps
                    .iter()
                    .find_map(|(rp, rn)| (rn == "rtx" && apt_is_red[usize::from(*rp)]).then_some(*rp));
                FecPts {
                    red: Some(red),
                    red_rtx,
                    ulpfec,
                    flexfec: None,
                }
            }
            Some(FecMechanism::FlexFec) => FecPts {
                flexfec: find("flexfec-03"),
                ..FecPts::default()
            },
            None => FecPts::default(),
        }
    }

    /// The scheme of received FEC, if any.
    fn receive_scheme(&self) -> Option<FecScheme> {
        if self.flexfec.is_some() {
            Some(FecScheme::Flexfec03)
        } else if self.red.is_some() && self.ulpfec.is_some() {
            Some(FecScheme::Ulpfec)
        } else {
            None
        }
    }
}

/// How often a sent stream's FEC protection is re-evaluated from its frames (receiver reports
/// re-evaluate it too).
const FEC_EVALUATION: Duration = Duration::from_secs(1);

/// The FEC protection of a sent stream: libwebrtc's policy (the loss maxima of the last 10 s,
/// the bits per frame, the RTT with NACK) with both factors within the configured bounds.
pub(crate) fn fec_protection(
    cfg: &ConfigInner,
    policy: &akio_rtp::fec::ProtectionPolicy,
    now: Instant,
) -> FecProtection {
    bounded(cfg, policy.protection(now))
}

/// `p` with both factors within the configured bounds, and the configured mask.
fn bounded(cfg: &ConfigInner, mut p: FecProtection) -> FecProtection {
    p.delta_rate = p.delta_rate.clamp(cfg.fec_min, cfg.fec_max);
    p.key_rate = p.key_rate.clamp(cfg.fec_min, cfg.fec_max);
    p.mask = cfg.fec_mask;
    p
}

/// Our default payload types.
fn local_codecs(cfg: &ConfigInner, kind: MediaKind) -> Vec<CodecParams> {
    let mut out = Vec::new();
    for c in &cfg.codecs {
        if c.kind() != kind {
            continue;
        }
        let (pt, rtx, clock, channels, fmtp) = match c {
            Codec::Opus => (111, None, 48_000, Some(2), "minptime=10;useinbandfec=1"),
            Codec::Pcmu => (0, None, 8000, None, ""),
            Codec::Pcma => (8, None, 8000, None, ""),
            Codec::G722 => (9, None, 8000, None, ""),
            Codec::Vp8 => (96, Some(97), 90_000, None, ""),
            Codec::Vp9 => (98, Some(99), 90_000, None, "profile-id=0"),
            Codec::H264 => (
                102,
                Some(103),
                90_000,
                None,
                "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f",
            ),
            Codec::H265 => (104, Some(105), 90_000, None, ""),
            Codec::Av1 => (45, Some(46), 90_000, None, ""),
        };
        let fb = our_fb(cfg, kind).into_iter().map(str::to_owned).collect();
        out.push(CodecParams {
            codec: *c,
            pt,
            clock,
            channels,
            fmtp: fmtp.to_owned(),
            rtx,
            fb,
        });
    }
    out
}

/// The format parameters this side writes for `c`: the negotiated ones (an answer carries
/// the offer's back), less Opus's declarations of the remote's own audio band
/// (`sprop-maxcapturerate`, `maxplaybackrate`, RFC 7587 §6.1), which are not this side's.
fn local_fmtp(c: &CodecParams) -> std::borrow::Cow<'_, str> {
    const OWN: [&str; 2] = ["sprop-maxcapturerate", "maxplaybackrate"];
    let theirs = |kv: &str| {
        kv.split_once('=')
            .is_some_and(|(k, _)| OWN.iter().any(|o| k.trim().eq_ignore_ascii_case(o)))
    };
    if c.codec != Codec::Opus || !c.fmtp.split(';').any(theirs) {
        return std::borrow::Cow::Borrowed(&c.fmtp);
    }
    let kept: Vec<&str> = c.fmtp.split(';').filter(|kv| !theirs(kv)).collect();
    std::borrow::Cow::Owned(kept.join(";"))
}

fn fmts_mask(m: &Media) -> [bool; 256] {
    let mut mask = [false; 256];
    for f in &m.fmts {
        if let Ok(pt) = f.parse::<u8>() {
            mask[usize::from(pt)] = true;
        }
    }
    mask
}

fn fmtp_index(m: &Media) -> [Option<&str>; 256] {
    let mut idx = [None; 256];
    for v in m.all("fmtp") {
        if let Some((p, rest)) = v.split_once(' ') {
            if let Ok(pt) = p.trim().parse::<u8>() {
                let slot = &mut idx[usize::from(pt)];
                if slot.is_none() {
                    *slot = Some(rest.trim());
                }
            }
        }
    }
    idx
}

fn fmtp_param<'a>(fmtp: &'a str, key: &str) -> Option<&'a str> {
    fmtp.split(';').find_map(|kv| {
        let (k, v) = kv.trim().split_once('=')?;
        k.trim().eq_ignore_ascii_case(key).then(|| v.trim())
    })
}

/// The payload types of a remote media section that this configuration supports.
fn remote_codecs(cfg: &ConfigInner, m: &Media, kind: MediaKind) -> Vec<CodecParams> {
    let mut maps: Vec<(u8, String, u32, Option<u8>)> = Vec::new();
    for v in m.all("rtpmap") {
        let Some((pt, enc)) = v.split_once(' ') else {
            continue;
        };
        let Ok(pt) = pt.trim().parse::<u8>() else {
            continue;
        };
        let mut f = enc.trim().split('/');
        let name = f.next().unwrap_or("").to_owned();
        let clock = f.next().and_then(|c| c.parse().ok()).unwrap_or(0);
        let ch = f.next().and_then(|c| c.parse().ok());
        if maps.iter().any(|x| x.0 == pt) {
            continue;
        }
        if maps.len() >= 128 {
            break;
        }
        maps.push((pt, name, clock, ch));
    }
    // Static payload types without rtpmap.
    for f in &m.fmts {
        if maps.len() >= 128 {
            break;
        }
        if let Ok(pt) = f.parse::<u8>() {
            if maps.iter().any(|x| x.0 == pt) {
                continue;
            }
            let name = match pt {
                0 => "PCMU",
                8 => "PCMA",
                9 => "G722",
                _ => continue,
            };
            maps.push((pt, name.to_owned(), 8000, None));
        }
    }
    let fmtp_of = |pt: u8| -> String {
        m.all("fmtp")
            .find_map(|v| {
                let (p, rest) = v.split_once(' ')?;
                (p.trim().parse::<u8>().ok()? == pt).then(|| rest.trim().to_owned())
            })
            .unwrap_or_default()
    };
    let fb_of = |pt: u8, ours: &[&str]| -> Vec<String> {
        let mut fb = Vec::new();
        for v in m.all("rtcp-fb") {
            let Some((p, rest)) = v.split_once(' ') else {
                continue;
            };
            let p = p.trim();
            if p != "*" && p.parse::<u8>().ok() != Some(pt) {
                continue;
            }
            let rest = rest.trim();
            if ours.contains(&rest) && !fb.iter().any(|x: &String| x == rest) {
                fb.push(rest.to_owned());
            }
        }
        fb
    };
    let ours = our_fb(cfg, kind);
    let mut out = Vec::new();
    for (pt, name, clock, ch) in &maps {
        let Some(codec) = Codec::from_name(name) else {
            continue;
        };
        if codec.kind() != kind || !cfg.codecs.contains(&codec) {
            continue;
        }
        let fmtp = fmtp_of(*pt);
        match codec {
            Codec::H264 if fmtp_param(&fmtp, "packetization-mode") != Some("1") => continue,
            Codec::Vp9 if fmtp_param(&fmtp, "profile-id").is_some_and(|p| p != "0") => continue,
            Codec::Opus if *clock != 48_000 => continue,
            _ => {}
        }
        let rtx = maps.iter().find_map(|(rp, rn, _, _)| {
            (rn.eq_ignore_ascii_case("rtx")
                && fmtp_param(&fmtp_of(*rp), "apt").and_then(|a| a.parse::<u8>().ok()) == Some(*pt))
            .then_some(*rp)
        });
        out.push(CodecParams {
            codec,
            pt: *pt,
            clock: if *clock == 0 { 90_000 } else { *clock },
            channels: *ch,
            fmtp,
            rtx,
            fb: fb_of(*pt, &ours),
        });
    }
    out
}

/// Bitmask bit for an [`Extension`] variant (9 known variants fit in `u16`).
fn ext_bit(e: Extension) -> u16 {
    let idx = Extension::ALL
        .iter()
        .position(|&x| x == e)
        .expect("all Extension variants are in Extension::ALL");
    1u16 << idx
}

/// Parses one `a=extmap` value into `(id, ext, encrypted)`.
fn parse_extmap_line(v: &str) -> Option<(u8, Extension, bool)> {
    let mut f = v.split_whitespace();
    let (id, mut uri) = (f.next()?, f.next()?);
    let id = id.split('/').next().unwrap_or("").parse::<u8>().ok()?;
    if id == 0 {
        return None;
    }
    let encrypted = uri == ENCRYPT_URI;
    if encrypted {
        uri = f.next()?;
    }
    Some((id, Extension::from_uri(uri)?, encrypted))
}

/// The extensions of a remote media section and the ids among them that are RFC 6904
/// encrypted: with `encrypt`, an extension offered both ways is taken encrypted (RFC 6904
/// §4), else encrypted variants are ignored.
fn remote_extmap(m: &Media, encrypt: bool) -> (ExtensionMap, Vec<u8>) {
    let mut map = ExtensionMap::new();
    let mut ids = Vec::new();
    if !encrypt {
        for v in m.all("extmap") {
            if let Some((id, e, false)) = parse_extmap_line(v) {
                map.insert(id, e);
            }
        }
        return (map, ids);
    }
    // Pass 1: collect encrypted extmap offerings deduplicated by `(id, ext)` so duplicates
    // cannot cause quadratic scans or unbounded allocations.
    let mut enc_mask: u16 = 0;
    let mut enc_seen = [0u16; 256];
    let mut enc = Vec::new();
    for v in m.all("extmap") {
        if let Some((id, e, true)) = parse_extmap_line(v) {
            let bit = ext_bit(e);
            enc_mask |= bit;
            let slot = &mut enc_seen[usize::from(id)];
            if *slot & bit == 0 {
                *slot |= bit;
                enc.push((id, e));
            }
        }
    }
    // Pass 2: insert plain entries unless the same extension was also offered encrypted.
    for v in m.all("extmap") {
        if let Some((id, e, false)) = parse_extmap_line(v) {
            if enc_mask & ext_bit(e) == 0 {
                map.insert(id, e);
            }
        }
    }
    for (id, e) in enc {
        if map.get(id).is_none() && map.id_of(e).is_none() {
            map.insert(id, e);
            ids.push(id);
        }
    }
    (map, ids)
}

/// The Opus RED payload type of a remote audio section that this configuration accepts:
/// The RED payload types of a remote audio section for codecs other than Opus: each
/// `red/<clock>` whose blocks (`fmtp <pt> <c>/<c>...`) are all one negotiated codec `c` of
/// that clock, with `c` (RED payload type, codec payload type).
fn remote_red_other(cfg: &ConfigInner, m: &Media, codecs: &[CodecParams]) -> Vec<(u8, u8)> {
    if cfg.audio_red.is_none() {
        return Vec::new();
    }
    let in_fmts = fmts_mask(m);
    let fmtps = fmtp_index(m);
    let mut seen = [false; 256];
    let mut out = Vec::new();
    for v in m.all("rtpmap") {
        let Some((pt, enc)) = v.split_once(' ') else {
            continue;
        };
        let Ok(pt) = pt.trim().parse::<u8>() else {
            continue;
        };
        let idx = usize::from(pt);
        if seen[idx] || !in_fmts[idx] {
            continue;
        }
        seen[idx] = true;
        let mut f = enc.trim().split('/');
        if !f.next().is_some_and(|n| n.eq_ignore_ascii_case("red")) {
            continue;
        }
        let Some(clock) = f.next().and_then(|c| c.parse::<u32>().ok()) else {
            continue;
        };
        let Some(fmtp) = fmtps[idx] else {
            continue;
        };
        let mut blocks = fmtp.split('/').map(|b| b.trim().parse::<u8>().ok());
        let Some(Some(first)) = blocks.next() else {
            continue;
        };
        let Some(c) = codecs.iter().find(|c| c.pt == first) else {
            continue;
        };
        if c.codec != Codec::Opus
            && c.codec.kind() == MediaKind::Audio
            && c.clock == clock
            && blocks.all(|b| b == Some(first))
        {
            out.push((pt, first));
            if out.len() >= 4 {
                break;
            }
        }
    }
    out
}

/// Our `red/8000` payload types for the non-Opus audio codecs of a line.
fn local_red_other(cfg: &ConfigInner, codecs: &[CodecParams]) -> Vec<(u8, u8)> {
    if cfg.audio_red.is_none() {
        return Vec::new();
    }
    codecs
        .iter()
        .filter_map(|c| match c.codec {
            Codec::Pcmu => Some((PCMU_RED_PT, c.pt)),
            Codec::Pcma => Some((PCMA_RED_PT, c.pt)),
            Codec::G722 => Some((G722_RED_PT, c.pt)),
            _ => None,
        })
        .collect()
}

/// `red/48000/2` whose blocks (`fmtp <pt> <opus>/<opus>...`) are all a negotiated Opus.
fn remote_red(cfg: &ConfigInner, m: &Media, codecs: &[CodecParams]) -> Option<u8> {
    cfg.opus_red?;
    let in_fmts = fmts_mask(m);
    let fmtps = fmtp_index(m);
    let mut seen = [false; 256];
    for v in m.all("rtpmap") {
        let Some((pt, enc)) = v.split_once(' ') else {
            continue;
        };
        let Ok(pt) = pt.trim().parse::<u8>() else {
            continue;
        };
        let idx = usize::from(pt);
        if seen[idx] || !in_fmts[idx] {
            continue;
        }
        seen[idx] = true;
        let mut f = enc.trim().split('/');
        if !f.next().is_some_and(|n| n.eq_ignore_ascii_case("red")) || f.next() != Some("48000") {
            continue;
        }
        let Some(fmtp) = fmtps[idx] else {
            continue;
        };
        let mut blocks = fmtp.split('/').map(|b| b.trim().parse::<u8>().ok());
        let Some(Some(first)) = blocks.next() else {
            continue;
        };
        let opus = codecs
            .iter()
            .any(|c| c.codec == Codec::Opus && c.pt == first);
        if opus && blocks.all(|b| b == Some(first)) {
            return Some(pt);
        }
    }
    None
}

/// Whether a description signals cryptex (RFC 9335), at session or media level.
fn has_cryptex(sdp: &Sdp) -> bool {
    sdp.has("cryptex") || sdp.media.iter().any(|m| m.port != 0 && m.has("cryptex"))
}

/// An SRTP context keyed by DTLS-SRTP, with the negotiated MKI if there is one (RFC 5764
/// §4.1.3).
pub(super) fn dtls_srtp(p: Profile, mki: Option<&[u8]>, key: &[u8], salt: &[u8]) -> Option<Srtp> {
    match mki.filter(|m| !m.is_empty()) {
        Some(m) => Srtp::new_with_mki(p, m, key, salt).ok(),
        None => Srtp::new(p, key, salt).ok(),
    }
}

fn local_extmap(kind: MediaKind) -> ExtensionMap {
    match kind {
        MediaKind::Audio => ExtensionMap::default_audio(),
        MediaKind::Video => ExtensionMap::default_video(),
    }
}

// ---- state ----

/// A received RTP stream.
#[derive(Debug)]
struct Recv {
    line: usize,
    stream: RecvStream,
    assembler: Option<(u8, FrameAssembler)>,
    rid: Option<String>,
    /// The burst / gap loss model of VoIP metrics (RFC 3611 §4.7), fed from the receipt log.
    burst: Option<akio_rtp::BurstLossModel>,
    /// The audio jitter buffer (ADR-087), in place of the assembler.
    jitter: Option<Box<playout::AudioJitter>>,
    /// The video playout buffer (ADR-092), after the assembler.
    video: Option<Box<playout::VideoJitter>>,
    /// Audio payload bytes and packets (of more than 2 bytes: not Opus DTX) since the last
    /// VoIP metrics report: the codec's bitrate for the E-model.
    audio_rate: (u64, u64),
    /// The media length of an audio packet, measured (ADR-092).
    audio_ptime: receipts::PacketTime,
    /// Sequence numbers the VoIP metrics reported lost, for a late discard of one of them
    /// in a later interval (ADR-092).
    reported_lost: VecDeque<u16>,
    /// Sequence numbers reported lost that arrived since, and whether they play (ADR-092
    /// update): taken back from the loss count, as played or discarded, by the next report.
    late_arrived: Vec<(u16, bool)>,
    /// Whether the video stream needs a keyframe, and when it last asked (ADR-092 update).
    keyframe: keyframe::KeyframeNeed,
}

/// How an incoming SSRC maps to a media line.
#[derive(Debug, Clone, Copy)]
struct Route {
    line: usize,
    /// For an RTX stream: the SSRC it repairs.
    repairs: Option<u32>,
}

/// One simulcast encoding this side sends (RFC 8853): its RID, RTP stream (with its own RTX
/// SSRC) and packetizers.
#[derive(Debug)]
struct SimEnc {
    rid: String,
    send: SendStream,
    packetizers: HashMap<u8, Box<dyn Packetizer>>,
    /// The answer accepted it (`a=simulcast:recv`); before an answer, every encoding is.
    active: bool,
    /// FEC protecting this encoding (ULPFEC in RED, or FlexFEC on `fec_send`).
    fec: FecSend,
    /// This encoding's FlexFEC stream (unsignaled: MID and the repaired RID name it).
    fec_send: SendStream,
    /// Forwarded RTP's renumbering on this encoding (ADR-187).
    fwd: forward::Renumber,
}

/// The FEC state of one sent stream: its encoder and protection policy, made on the first
/// protected write, and the packets sent and retransmitted at the previous report.
#[derive(Debug, Default)]
struct FecSend {
    enc: Option<FecEncoder>,
    /// libwebrtc's protection policy for the stream, fed with its frames and the receiver's
    /// loss.
    policy: Option<akio_rtp::fec::ProtectionPolicy>,
    /// When the policy last set the encoder's protection (it is re-evaluated every second and
    /// with every receiver report, not per frame).
    evaluated: Option<Instant>,
    /// A depacketizer of the sent codec, to tell keyframes (key factors).
    depack: Option<(u8, Box<dyn akio_rtp::codec::Depacketizer>)>,
    prev: (u64, u64),
}

/// Most simulcast encodings of one line (and RIDs accepted from a remote offer).
pub(crate) const MAX_SIMULCAST: usize = 8;

/// The RIDs of `a=simulcast:<dir> ...` in `m` (RFC 8853 §5.1): the first alternative of each
/// stream, paused ones (`~`) left out.
fn simulcast_rids(m: &Media, dir: &str) -> Option<Vec<String>> {
    let v = m.get("simulcast")?;
    let mut it = v.split_whitespace();
    while let Some(d) = it.next() {
        let list = it.next()?;
        if d != dir {
            continue;
        }
        let rids = list
            .split(';')
            .filter_map(|alt| alt.split(',').next())
            .filter(|r| !r.starts_with('~') && valid_rid(r))
            .take(MAX_SIMULCAST)
            .map(str::to_owned)
            .collect();
        return Some(rids);
    }
    None
}

/// RFC 8851 `rid-id`: letters, digits, `-` and `_` (at most 16 here, as browsers).
pub(crate) fn valid_rid(r: &str) -> bool {
    !r.is_empty()
        && r.len() <= 16
        && r.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Debug)]
struct MediaLine {
    mid: Mid,
    kind: MediaKind,
    /// What the application asked for.
    want: Direction,
    /// The negotiated direction (from this side).
    dir: Direction,
    stopped: bool,
    negotiated: bool,
    codecs: Vec<CodecParams>,
    ext: ExtensionMap,
    stream_id: String,
    track_id: String,
    send: SendStream,
    packetizers: HashMap<u8, Box<dyn Packetizer>>,
    last_pt: Option<u8>,
    remote_ssrcs: Vec<u32>,
    remote_rtx: HashMap<u32, u32>,
    fir_seq: u8,
    /// Simulcast encodings this side sends; empty without simulcast.
    sim: Vec<SimEnc>,
    /// RIDs the remote's offer sends (`a=simulcast:send`): the answer receives them.
    recv_rids: Vec<String>,
    /// FEC payload types (offered, then negotiated).
    fec_pts: FecPts,
    /// Our FlexFEC stream (used when `flexfec-03` is negotiated and this line sends).
    fec_send: SendStream,
    /// FEC protecting the sent (not simulcast) stream.
    fec: FecSend,
    /// Remote FlexFEC SSRCs (`a=ssrc-group:FEC-FR`) and the SSRC each protects.
    remote_fec: HashMap<u32, u32>,
    /// RTCP XR receiver reference times were negotiated.
    xr: bool,
    /// The RTCP XR blocks about received streams both sides listed (`a=rtcp-xr`).
    xr_blocks: XrBlocks,
    /// What the application knows of the VoIP quality of the streams received on this line
    /// (levels, echo, jitter buffer, concealment, its own scores), for the XR VoIP metrics.
    voip: akio_rtp::VoipQuality,
    /// The E-model codec values the application chose (`None`: by the received codec).
    voip_model: Option<akio_rtp::EModel>,
    /// The audio band of the Opus stream received on this line, from the remote's
    /// `sprop-maxcapturerate` (ADR-092 update).
    opus_band: akio_rtp::OpusBand,
    /// RFC 6679 (`a=ecn-capable-rtp`) as negotiated for this section (ADR-082).
    ecn6679: Option<ecn_fb::LineEcn>,
    /// A TMMBR this side keeps requesting from the remote sender (bits per second).
    tmmbr_req: Option<u64>,
    /// The Opus RED payload type (offered, then negotiated) of an audio line.
    red: Option<u8>,
    /// The last audio payloads sent (RTP timestamp, payload), redundancy for the next RED,
    /// and the payload type they are of.
    red_hist: VecDeque<(u32, Vec<u8>)>,
    red_hist_pt: Option<u8>,
    /// RED for audio codecs other than Opus: (RED payload type, codec payload type).
    red_other: Vec<(u8, u8)>,
    /// RFC 6904 encrypted extension ids of [`ext`](Self::ext).
    enc_ids: Vec<u8>,
    /// Forwarded RTP's renumbering on the sent stream (ADR-187).
    fwd: forward::Renumber,
}

impl MediaLine {
    fn new(
        mid: Mid,
        kind: MediaKind,
        want: Direction,
        stream_id: Option<String>,
        track_id: Option<String>,
        rids: &[String],
    ) -> MediaLine {
        let ssrc = random_u32();
        let rtx = random_u32();
        let sim = rids
            .iter()
            .take(MAX_SIMULCAST)
            .map(|r| SimEnc {
                rid: r.clone(),
                send: SendStream::new(
                    random_u32(),
                    90_000,
                    Some(random_u32()),
                    random_u32() as u16,
                ),
                packetizers: HashMap::new(),
                active: true,
                fec: FecSend::default(),
                fec_send: SendStream::new(random_u32(), 90_000, None, random_u32() as u16),
                fwd: forward::Renumber::default(),
            })
            .collect();
        MediaLine {
            mid,
            kind,
            want,
            dir: want,
            stopped: false,
            negotiated: false,
            codecs: Vec::new(),
            ext: local_extmap(kind),
            stream_id: stream_id.unwrap_or_else(|| random_token(12)),
            track_id: track_id.unwrap_or_else(|| random_token(12)),
            send: SendStream::new(ssrc, 90_000, Some(rtx), random_u32() as u16),
            packetizers: HashMap::new(),
            last_pt: None,
            remote_ssrcs: Vec::new(),
            remote_rtx: HashMap::new(),
            fir_seq: 0,
            sim,
            recv_rids: Vec::new(),
            fec_pts: FecPts::default(),
            fec_send: SendStream::new(random_u32(), 90_000, None, random_u32() as u16),
            fec: FecSend::default(),
            remote_fec: HashMap::new(),
            xr: false,
            xr_blocks: XrBlocks::NONE,
            voip: akio_rtp::VoipQuality::default(),
            voip_model: None,
            opus_band: akio_rtp::OpusBand::Fullband,
            ecn6679: None,
            tmmbr_req: None,
            red: None,
            red_hist: VecDeque::new(),
            red_hist_pt: None,
            red_other: Vec::new(),
            enc_ids: Vec::new(),
            fwd: forward::Renumber::default(),
        }
    }

    /// The scheme of the FEC this line sends with its media, if negotiated (on a simulcast
    /// line per encoding).
    fn fec_send_scheme(&self) -> Option<FecScheme> {
        if self.kind != MediaKind::Video || !self.negotiated {
            return None;
        }
        self.fec_pts.receive_scheme()
    }

    /// The send stream and FEC state of encoding `enc` (`None`: the main stream).
    fn fec_of(&mut self, enc: Option<usize>) -> (&SendStream, &mut FecSend) {
        match enc {
            Some(i) => {
                let e = &mut self.sim[i];
                (&e.send, &mut e.fec)
            }
            None => (&self.send, &mut self.fec),
        }
    }

    /// The send stream with SSRC `ssrc`: `None` for the main one, else the encoding's index.
    fn send_of(&self, ssrc: u32) -> Option<Option<usize>> {
        if self.sim.is_empty() && self.send.ssrc() == ssrc {
            return Some(None);
        }
        self.sim
            .iter()
            .position(|e| e.send.ssrc() == ssrc)
            .map(Some)
    }

    fn send_mut(&mut self, enc: Option<usize>) -> &mut SendStream {
        match enc {
            Some(i) => &mut self.sim[i].send,
            None => &mut self.send,
        }
    }

    /// The round-trip time of the first stream that has one.
    fn rtt(&self) -> Option<Duration> {
        self.send
            .rtt()
            .or_else(|| self.sim.iter().find_map(|e| e.send.rtt()))
    }

    fn codec(&self, pt: u8) -> Option<&CodecParams> {
        self.codecs.iter().find(|c| c.pt == pt)
    }

    /// The codec an RTX payload type repairs.
    fn rtx_of(&self, pt: u8) -> Option<&CodecParams> {
        self.codecs.iter().find(|c| c.rtx == Some(pt))
    }

    /// Whether `pt` is a negotiated payload type of this line (media, RTX, FEC or RED).
    fn knows_pt(&self, pt: u8) -> bool {
        let f = &self.fec_pts;
        self.codec(pt).is_some()
            || self.rtx_of(pt).is_some()
            || [f.red, f.red_rtx, f.ulpfec, f.flexfec, self.red].contains(&Some(pt))
            || self.red_other.iter().any(|r| r.0 == pt)
    }

    /// Whether `pt` is an RTX payload type of this line.
    fn is_rtx(&self, pt: u8) -> bool {
        self.rtx_of(pt).is_some() || self.fec_pts.red_rtx == Some(pt)
    }

    /// Whether `ssrc` is one this line sends media from.
    fn sends_ssrc(&self, ssrc: u32) -> bool {
        self.send_of(ssrc).is_some()
    }
}

#[derive(Debug)]
struct Channel {
    cfg: ChannelConfig,
    stream: Option<u16>,
}

/// An offer this side sent and awaits the answer of.
#[derive(Debug)]
struct Pending {
    /// Lines added by the offer.
    new_lines: Vec<Mid>,
}

/// One peer connection, sans-io.
pub(crate) struct Rtc {
    cfg: ConfigInner,
    /// The endpoint conceals host candidates: a plain (no-ICE) description would reveal the
    /// real host address and is refused.
    conceal: bool,
    lite: bool,
    ice: IceAgent,
    ice_state: IceConnectionState,
    identity: Identity,
    remote_fp: Option<Fingerprint>,
    dtls_role: Option<Role>,
    dtls: Option<Connection>,
    /// The SRTP keys are in place and ICE has a pair: by DTLS-SRTP, or with SDES-SRTP keys
    /// once ICE selected a pair.
    dtls_connected: bool,
    /// SDES-SRTP (RFC 4568), when the session uses it instead of DTLS-SRTP.
    sdes: sdes::Sdes,
    srtp_tx: Option<Srtp>,
    srtp_rx: Option<Srtp>,
    /// Recently protected SRTP datagrams by (send time, SSRC, sequence number), for NACK
    /// retransmissions of streams without RTX: the same bytes, same index, no nonce reuse.
    protected: VecDeque<(Instant, u32, u16, Vec<u8>)>,
    sctp: Option<Association>,
    app_mid: Option<Mid>,
    app_negotiated: bool,
    remote_max_message: usize,
    channels: HashMap<ChannelId, Channel>,
    by_stream: HashMap<u16, ChannelId>,
    next_channel: usize,
    media: Vec<MediaLine>,
    next_mid: usize,
    session_id: u64,
    sdp_version: u64,
    pending: Option<Pending>,
    /// Whether any offer/answer completed.
    negotiated: bool,
    recv: HashMap<u32, Recv>,
    routes: HashMap<u32, Route>,
    ext: ExtensionMap,
    twcc_tx: TwccSender,
    twcc_rx: TwccReceiver,
    twcc_media_ssrc: u32,
    bwe: Option<BandwidthEstimator>,
    last_estimate: u64,
    next_rtcp: Option<Instant>,
    next_stats: Option<Instant>,
    cname: String,
    /// (local address to send from, destination, datagram, ECN codepoint).
    transmits: VecDeque<(SocketAddr, SocketAddr, Vec<u8>, u8)>,
    events: VecDeque<RtcEvent>,
    alive: bool,
    closed_emitted: bool,
    stats: Stats,
    remote_addr: Option<SocketAddr>,
    /// The local address the first DTLS datagram arrived on (where DTLS answers go before ICE
    /// has a pair).
    remote_local: Option<SocketAddr>,
    /// Remote candidates whose address is an mDNS name: (name, candidate line), for the
    /// endpoint's resolver ([`Rtc::take_mdns`]).
    mdns_wanted: Vec<(String, String)>,
    /// FEC decoders by protected (received) media SSRC.
    fec_rx: HashMap<u32, FecDecoder>,
    /// RFC 8888 feedback was negotiated: it replaces transport-wide feedback.
    ccfb: bool,
    ccfb_rx: CcfbReceiver,
    ccfb_tx: CcfbSender,
    /// Answers the remote receivers' XR reference times.
    rrtr: RrtrResponder,
    /// The round-trip time from the last DLRR.
    xr_rtt: Option<Duration>,
    /// TMMBR state per sent SSRC.
    tmmbr: HashMap<u32, TmmbrState>,
    /// The NTP time of an instant: RTCP times follow the monotonic clock of the `now`
    /// arguments from there.
    ntp_anchor: (Instant, u64),
    /// The last REMB.
    remb: Option<u64>,
    /// Cryptex (RFC 9335) was negotiated: sent packets use it.
    cryptex: bool,
    /// RFC 6904 encrypted extension ids of the BUNDLE transport.
    enc_ids: Vec<u8>,
    /// The ids the SRTP contexts encrypt now.
    srtp_enc_ids: Vec<u8>,
    /// The DTLS version, once connected.
    dtls_version: Option<DtlsVersion>,
    /// The ICE pair the estimate was made on (a new one restarts it, ADR-050).
    probe_pair: Option<(SocketAddr, SocketAddr)>,
    /// The DTLS handshake of component 1 completed (its SRTP keys are in place).
    dtls_up: bool,
    /// RTCP on its own ICE component (ADR-058): the local candidates of component 2, its
    /// DTLS association and SRTCP keys.
    rtcp: rtcp_mux::RtcpComponent,
    /// The SDES items last received per remote SSRC.
    remote_sdes: HashMap<u32, Vec<akio_rtp::SdesItem>>,
    /// The pacer of the send path (ADR-073): queued media while the estimator is on.
    pacer: pacing::Pacer,
    /// The ECN codepoint of the datagram being received ([`Rtc::set_rx_ecn`]).
    rx_ecn: u8,
    /// Transports beyond the primary (no BUNDLE) and plain ones (no ICE), ADR-072.
    xt: transports::Extra,
    /// ECN marking of the current transport's path (ADR-077).
    ecn: ecn::EcnPath,
    /// RFC 6679 signalling (ADR-082): its receiving side, and what was negotiated.
    ecn6679: ecn_fb::Session,
    /// DTLS handshakes made with an MKI offered (its value; ADR-082).
    dtls_mki_gen: u32,
    /// Local candidate addresses whose paths carry no ECN codepoint (ICE-TCP, TURN over
    /// TCP / TLS): no marking there (ADR-082).
    no_ecn: Vec<SocketAddr>,
    /// Latching the current transport's remote without ICE (ADR-077), the source and local
    /// address of the datagram being received while latching, and whether a packet
    /// authenticated during [`Rtc::latch_receive`].
    latch: latch::Latch,
    latch_rx: Option<(SocketAddr, SocketAddr)>,
    latch_took: bool,
    /// The next RFC 6263 keepalive without ICE (ADR-086).
    keepalive_next: Option<Instant>,
    /// SFU state (ADR-187): the receive bitrate cap told as REMB, when consent failure is
    /// reported.
    fwd: forward::PeerFwd,
}

/// The TMMBR requests about one sent stream and its packet rate (for the overhead term).
#[derive(Debug)]
struct TmmbrState {
    handler: TmmbrHandler,
    bound: Option<u64>,
    packets: u64,
    at: Instant,
    pps: f64,
}

/// Sent SSRCs with TMMBR state.
const MAX_TMMBR_STREAMS: usize = 16;

#[derive(Debug, Default, Clone, Copy)]
struct Stats {
    bytes_sent: u64,
    bytes_received: u64,
    packets_sent: u64,
    packets_received: u64,
    fec_sent: u64,
    fec_received: u64,
    fec_recovered: u64,
    /// Media packets FEC rebuilt in part and handed to the depacketizer.
    fec_partial: u64,
    /// Received RTP packets that arrived ECN-capable, and marked CE.
    ecn_ect_received: u64,
    ecn_ce_received: u64,
    cryptex_received: u64,
    red_recovered: u64,
    /// Keyframe requests sent because received video could not be decoded (ADR-092 update).
    keyframes_requested: u64,
    /// Totals of the remote receivers' XR loss and duplicate RLE blocks.
    xr_received: u64,
    xr_lost: u64,
    xr_duplicated: u64,
}

impl std::fmt::Debug for Rtc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rtc")
            .field("ufrag", &self.local_ufrag())
            .field("ice", &self.ice_state)
            .field("dtls_connected", &self.dtls_connected)
            .finish_non_exhaustive()
    }
}

/// mDNS candidates waiting for the resolver at once.
const MAX_MDNS_WANTED: usize = 32;

impl Rtc {
    /// A peer; `lite` runs an ICE-lite agent. Generates the DTLS certificate.
    pub(crate) fn new(cfg: ConfigInner, lite: bool, now: Instant) -> Result<Rtc, RtcErr> {
        let identity =
            Identity::generate_self_signed().map_err(|e| err(format!("certificate: {e}")))?;
        let mut ice_cfg = IceConfig::new(lite, false);
        ice_cfg.aggressive_nomination = cfg.ice_aggressive;
        ice_cfg.renomination = cfg.ice_renomination;
        if let Some((d, _)) = cfg.ice_timeouts {
            ice_cfg.consent_timeout = d;
            ice_cfg.consent_interval = ice_cfg.consent_interval.min(d / 3);
        }
        let ice = IceAgent::new(ice_cfg, now);
        let (min, max) = cfg.bwe_bounds;
        let bwe = cfg.bwe.map(|b| {
            let mut e = BandwidthEstimator::new(b).with_bounds(min, max);
            if cfg.ecn == crate::types::EcnMarking::Ect1 {
                // RFC 9331 §4.3: ECT(1) traffic responds to CE scalably (L4S).
                e.set_ecn_response(akio_rtp::EcnResponse::Scalable);
            }
            e
        });
        Ok(Rtc {
            conceal: false,
            lite,
            ice,
            ice_state: IceConnectionState::New,
            identity,
            remote_fp: None,
            dtls_role: None,
            dtls: None,
            dtls_connected: false,
            sdes: sdes::Sdes::default(),
            srtp_tx: None,
            srtp_rx: None,
            protected: VecDeque::new(),
            sctp: None,
            app_mid: None,
            app_negotiated: false,
            remote_max_message: 65_536,
            channels: HashMap::new(),
            by_stream: HashMap::new(),
            next_channel: 0,
            media: Vec::new(),
            next_mid: 0,
            session_id: random_u64(),
            sdp_version: 1,
            pending: None,
            negotiated: false,
            recv: HashMap::new(),
            routes: HashMap::new(),
            ext: ExtensionMap::new(),
            twcc_tx: TwccSender::new(),
            twcc_rx: TwccReceiver::new(),
            twcc_media_ssrc: 0,
            last_estimate: 0,
            bwe,
            next_rtcp: None,
            next_stats: cfg.stats_interval.map(|d| now + d),
            cname: {
                // RFC 7022 §4.2: a new random CNAME per peer connection.
                let mut b = [0u8; 12];
                fill_random(&mut b);
                akio_rtp::random_cname(&b)
            },
            transmits: VecDeque::new(),
            events: VecDeque::new(),
            alive: true,
            closed_emitted: false,
            stats: Stats::default(),
            remote_addr: None,
            remote_local: None,
            mdns_wanted: Vec::new(),
            fec_rx: HashMap::new(),
            ccfb: false,
            ccfb_rx: CcfbReceiver::new(),
            ccfb_tx: CcfbSender::new(),
            rrtr: RrtrResponder::new(),
            xr_rtt: None,
            tmmbr: HashMap::new(),
            remb: None,
            cryptex: false,
            enc_ids: Vec::new(),
            srtp_enc_ids: Vec::new(),
            dtls_version: None,
            probe_pair: None,
            dtls_up: false,
            rtcp: rtcp_mux::RtcpComponent::default(),
            remote_sdes: HashMap::new(),
            pacer: pacing::Pacer::default(),
            rx_ecn: 0,
            xt: transports::Extra::default(),
            ecn: ecn::EcnPath::default(),
            ecn6679: ecn_fb::Session::default(),
            dtls_mki_gen: 0,
            no_ecn: Vec::new(),
            latch: latch::Latch::default(),
            latch_rx: None,
            keepalive_next: None,
            latch_took: false,
            fwd: forward::PeerFwd::default(),
            ntp_anchor: (now, akio_rtp::ntp_time(SystemTime::now())),
            cfg,
        })
    }

    /// The 64-bit NTP time of `now`.
    fn ntp(&self, now: Instant) -> u64 {
        let (at, base) = self.ntp_anchor;
        let d = now.saturating_duration_since(at);
        let frac = (u128::from(d.subsec_nanos()) << 32) / 1_000_000_000;
        base.wrapping_add((d.as_secs() << 32) | frac as u64)
    }

    pub(crate) fn local_ufrag(&self) -> String {
        self.ice.local_credentials().ufrag.clone()
    }

    /// Whether a STUN message carries a MESSAGE-INTEGRITY under the local password of this
    /// peer's primary or any extra transport (the current or previous ICE generation).
    pub(crate) fn check_stun_integrity(&self, m: &akio_turn::stun::Message<'_>) -> bool {
        self.ice.check_stun_integrity(m)
            || self
                .xt
                .tps
                .iter()
                .any(|(_, t)| t.agent().check_stun_integrity(m))
    }

    pub(crate) fn add_local_candidate(&mut self, c: IceCandidate) {
        if c.addr().ip().is_loopback() {
            // A loopback-bound deployment (including local tests) legitimately exchanges
            // loopback candidates; the ICE agent refuses them everywhere else.
            self.ice.set_allow_loopback_remote(true);
            if self.tp_entry() {
                self.tp_each(|s| s.ice.set_allow_loopback_remote(true));
            }
        }
        if is_link_local(c.addr().ip()) {
            // A link-local deployment exchanges link-local candidates (mDNS-resolved
            // addresses, for example); the ICE agent refuses them by default.
            self.ice.set_allow_link_local_remote(true);
            if self.tp_entry() {
                self.tp_each(|s| s.ice.set_allow_link_local_remote(true));
            }
        }
        if c.tcp_type().is_some() {
            self.set_no_ecn(c.addr());
        }
        if self.tp_entry() {
            self.tp_each(|s| s.add_local_candidate(c.clone()));
        }
        if c.component() == 2 {
            // Kept for a session without rtcp-mux (the agent has one component until then).
            self.rtcp.add_candidate(&c);
        }
        self.ice.add_local_candidate(c);
    }

    pub(crate) fn add_remote_candidate(&mut self, c: IceCandidate) {
        self.ice.add_remote_candidate(c);
    }

    /// An ICMP error about a datagram from local address `local` to `remote` (read on the
    /// endpoint's own socket for a host candidate, or relayed by a TURN server for a relayed
    /// one): a hard one fails the pairs from `local` to
    /// `remote` whose check is in flight, in every transport's agent
    /// ([`akio_ice::IceAgent::handle_icmp_error`]). Whether a pair failed.
    pub(crate) fn icmp_error(
        &mut self,
        now: Instant,
        local: SocketAddr,
        remote: SocketAddr,
        icmp_type: u8,
        code: u8,
    ) -> bool {
        let mut failed = false;
        if self.tp_entry() {
            self.tp_each(|s| failed |= s.icmp_error(now, local, remote, icmp_type, code));
        }
        failed
            | self
                .ice
                .handle_icmp_error(now, local, remote, icmp_type, code)
    }

    /// Adds a remote candidate line (`candidate:...`): one whose address is an mDNS name is
    /// kept for the resolver ([`Rtc::take_mdns`]); `Err` for anything else that does not
    /// parse (FQDNs included).
    pub(crate) fn add_remote_candidate_line(
        &mut self,
        line: &str,
    ) -> Result<(), akio_ice::ParseError> {
        let mut name = None;
        let r = IceCandidate::parse_resolved(line, |n| {
            name = Some(n.to_owned());
            None
        });
        match (r, name) {
            (Ok(c), _) => {
                self.ice.add_remote_candidate(c);
                Ok(())
            }
            (Err(akio_ice::ParseError::Mdns), Some(n)) => {
                if self.mdns_wanted.len() < MAX_MDNS_WANTED {
                    self.mdns_wanted.push((n, line.to_owned()));
                }
                Ok(())
            }
            (Err(e), _) => Err(e),
        }
    }

    /// The mDNS candidates received since the last call, with the remote ufrag they belong
    /// to; `None` (and no allocation: this runs on every drive) when there are none.
    pub(crate) fn take_mdns(&mut self) -> Option<(Vec<(String, String)>, String)> {
        if self.tp_entry() && self.mdns_wanted.is_empty() {
            let k = self.tp_with_mdns()?;
            return self
                .with_tp(k, Rtc::take_mdns)
                .map(|(v, u)| (v, Self::mdns_token(k, &u)));
        }
        if self.mdns_wanted.is_empty() {
            return None;
        }
        let ufrag = self
            .ice
            .remote_credentials()
            .map(|c| c.ufrag.clone())
            .unwrap_or_default();
        Some((std::mem::take(&mut self.mdns_wanted), ufrag))
    }

    /// A resolved mDNS candidate, unless the remote restarted ICE since (`ufrag` is the
    /// remote ufrag when it arrived) or the resolved address is disallowed.
    pub(crate) fn add_resolved_candidate(&mut self, c: IceCandidate, ufrag: &str) {
        let (k, ufrag) = Self::mdns_untoken(ufrag);
        if k != 0 && self.tp_entry() {
            return self.with_tp(k, |s| s.add_resolved_candidate(c, ufrag));
        }
        let addr = c.addr();
        let ip = addr.ip();
        let same_family_loopback = self
            .ice
            .local_candidates()
            .iter()
            .any(|l| l.addr().is_ipv6() == addr.is_ipv6() && l.addr().ip().is_loopback());
        let same_family_link_local = self
            .ice
            .local_candidates()
            .iter()
            .any(|l| l.addr().is_ipv6() == addr.is_ipv6() && is_link_local(l.addr().ip()));
        if !transports::plain_addr_allowed(addr, same_family_loopback, same_family_link_local)
            || matches!(ip, std::net::IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
        {
            return;
        }
        if self
            .ice
            .remote_credentials()
            .is_some_and(|r| r.ufrag == ufrag)
        {
            self.ice.add_remote_candidate(c);
        }
    }

    pub(crate) fn is_connected(&self) -> bool {
        self.dtls_connected
            && self.ice.send_pair().is_some()
            && (self.ice.components() == 1 || self.ice.send_pair_of(2).is_some())
            && (!self.tp_entry() || self.tp_all_connected())
    }

    pub(crate) fn is_alive(&self) -> bool {
        self.alive
    }

    // ---- SDP ----

    /// A change set for `SdpChanges`, numbered after what exists.
    pub(crate) fn changes(&self) -> Changes<'static> {
        Changes {
            next_channel: self.next_channel,
            next_mid: self.next_mid,
            ops: Vec::new(),
            _rtc: PhantomData,
        }
    }

    fn mid_free(&self, mid: &Mid) -> bool {
        !self.media.iter().any(|m| m.mid == *mid) && self.app_mid != Some(*mid)
    }

    fn alloc_mid(&mut self) -> Mid {
        loop {
            let m = Mid::new(&self.next_mid.to_string());
            self.next_mid += 1;
            if self.mid_free(&m) {
                return m;
            }
        }
    }

    /// Applies a change set; returns the offer when it needs negotiation.
    pub(crate) fn apply(
        &mut self,
        now: Instant,
        ch: Changes<'_>,
    ) -> Result<Option<String>, RtcErr> {
        if !self.negotiated && self.pending.is_none() {
            // The first offer decides how the session is keyed.
            self.sdes.active = self.cfg.sdes;
            if self.sdes.active {
                sdes::PROTOS[0].clone_into(&mut self.sdes.proto);
            }
            // ... and whether ICE runs.
            if self.conceal && !self.cfg.ice {
                return Err(err(
                    "a plain (no-ICE) offer cannot be created while host candidates are concealed",
                ));
            }
            self.xt.plain = !self.cfg.ice;
        }
        let first_offer = !self.negotiated && self.pending.is_none();
        if first_offer && self.cfg.rtcp_mux == RtcpMuxPolicy::Off && !self.rtcp.has_candidates() {
            return Err(err(
                "RTCP without rtcp-mux needs component-2 candidates (Endpoint::bind_rtcp)",
            ));
        }
        let unbundled = self.unbundled()
            || (first_offer && self.cfg.bundle == crate::types::BundlePolicy::Disabled);
        if (self.ice.components() == 2 || (first_offer && self.cfg.rtcp_mux == RtcpMuxPolicy::Off))
            && self.sections_after(&ch.ops) > 1
            && !unbundled
        {
            return Err(err(
                "a bundled session without rtcp-mux has one media section and no data channels \
                 (BundlePolicy::Disabled gives each section its own transport)",
            ));
        }
        if first_offer && self.cfg.rtcp_mux == RtcpMuxPolicy::Off {
            self.use_rtcp_component(now);
        }
        self.next_channel = self.next_channel.max(ch.next_channel);
        self.next_mid = self.next_mid.max(ch.next_mid);
        let needs_offer = ch.ops.iter().any(|o| !matches!(o, Change::AddChannel(..)))
            || (ch.ops.iter().any(|o| matches!(o, Change::AddChannel(..)))
                && !self.app_negotiated
                && self.app_mid.is_none());
        let mut new_lines = Vec::new();
        let mut restart = None;
        for op in ch.ops {
            match op {
                Change::AddChannel(id, cfg) => {
                    self.channels.insert(id, Channel { cfg, stream: None });
                }
                Change::AddMedia {
                    mid,
                    kind,
                    dir,
                    stream_id,
                    track_id,
                    rids,
                } => {
                    let mid = if self.mid_free(&mid) {
                        mid
                    } else {
                        self.alloc_mid()
                    };
                    let mut line = MediaLine::new(mid, kind, dir, stream_id, track_id, &rids);
                    line.codecs = local_codecs(&self.cfg, kind);
                    line.fec_pts = FecPts::local(&self.cfg, kind);
                    line.red = (kind == MediaKind::Audio
                        && self.cfg.opus_red.is_some()
                        && line.codecs.iter().any(|c| c.codec == Codec::Opus))
                    .then_some(OPUS_RED_PT);
                    if kind == MediaKind::Audio {
                        line.red_other = local_red_other(&self.cfg, &line.codecs);
                    }
                    self.media.push(line);
                    new_lines.push(mid);
                }
                Change::SetDirection(mid, dir) => {
                    if let Some(l) = self.media.iter_mut().find(|l| l.mid == mid) {
                        l.want = dir;
                    }
                }
                Change::StopMedia(mid) => {
                    if let Some(l) = self.media.iter_mut().find(|l| l.mid == mid) {
                        l.stopped = true;
                        l.want = Direction::Inactive;
                    }
                }
                Change::IceRestart(keep) => {
                    self.ice.restart(Credentials::random(), keep);
                    restart = Some(keep);
                }
            }
        }
        if let Some(keep) = restart {
            self.restart_extra(keep);
        }
        if !self.channels.is_empty() && self.app_mid.is_none() {
            self.app_mid = Some(self.alloc_mid());
        }
        self.open_pending_channels(now);
        if !needs_offer {
            return Ok(None);
        }
        if !self.lite {
            self.ice.set_controlling(true);
        }
        // BundlePolicy::Disabled: a transport per section in use (new sections get theirs).
        self.split_for_offer(now);
        let mki = usize::from(self.cfg.sdes_mki);
        let offer_keys = |s: &mut Rtc| {
            if !s.lite {
                s.ice.set_controlling(true);
            }
            if s.sdes.active {
                s.sdes.offer_lines(mki);
            }
        };
        offer_keys(self);
        self.tp_each(offer_keys);
        self.pending = Some(Pending { new_lines });
        Ok(Some(self.write_sdp_tp(true)))
    }

    /// Applies the remote answer to our pending offer.
    pub(crate) fn accept_answer(&mut self, now: Instant, answer: &str) -> Result<(), RtcErr> {
        let sdp = Sdp::parse(answer).map_err(err)?;
        let pending = self.pending.take().ok_or_else(|| err("no offer pending"))?;
        // An answer that leaves our BUNDLE group out: a transport per section (RFC 9143
        // §7.3.3), on the credentials our offer gave every section.
        let refused = !self.unbundled() && !transports::bundles(&sdp);
        if refused && self.negotiated && rtcp_mux::sections_in_use(&sdp) > 1 {
            return Err(err("the answer stopped bundling an established session"));
        }
        let refused = refused && !self.negotiated;
        if self.sdes.active && !self.unbundled() && !refused {
            self.sdes.accept_answer(&sdp).map_err(err)?;
        }
        if !self.negotiated && self.ice.components() == 1 && self.offers_rtcp_component() {
            // A `Negotiate` offer: the answer picks (RFC 5761 §5.1.1).
            if !rtcp_mux::muxed(&sdp) {
                if rtcp_mux::sections_in_use(&sdp) > 1 && !refused && !self.unbundled() {
                    return Err(err(
                        "an answer without rtcp-mux must keep one section in use (no BUNDLE)",
                    ));
                }
                self.use_rtcp_component(now);
            }
        }
        if refused || self.unbundled() {
            // Transports of the sections the answer rejected close.
            self.split_transports(now, &Self::remote_mids(&sdp), true);
            self.apply_split_transport(&sdp, false)?;
        } else if self.xt.plain {
            self.apply_plain_bundled(&sdp)?;
        } else {
            self.apply_remote_transport(&sdp, false)?;
        }
        self.cryptex = self.cfg.cryptex && has_cryptex(&sdp);
        // DTLS runs for DTLS-SRTP, and for data channels next to SDES media.
        let setup = sdp
            .media
            .iter()
            .filter(|m| m.port != 0)
            .find_map(|m| m.get("setup"))
            .or_else(|| sdp.get("setup"));
        if self.dtls_role.is_none() && (!self.sdes.active || setup.is_some()) {
            self.dtls_role = Some(if setup == Some("passive") {
                Role::Client
            } else {
                Role::Server
            });
        }
        for m in &sdp.media {
            let Some(mid) = m.get("mid").map(Mid::new) else {
                continue;
            };
            if Some(mid) == self.app_mid {
                self.app_negotiated = m.port != 0;
                if let Some(v) = m.get("max-message-size").and_then(|v| v.parse().ok()) {
                    self.remote_max_message = v;
                }
                continue;
            }
            let cfg = self.cfg.clone();
            let ecn_ice = self.ecn_ice_capable();
            let Some(idx) = self.media.iter().position(|l| l.mid == mid) else {
                continue;
            };
            let line = &mut self.media[idx];
            if m.port == 0 {
                line.stopped = true;
                line.dir = Direction::Inactive;
                continue;
            }
            let remote_dir = m
                .attrs
                .iter()
                .find_map(|a| Direction::parse(&a.key))
                .unwrap_or(Direction::SendRecv);
            line.dir = line.want.intersect(remote_dir.reverse());
            line.codecs = remote_codecs(&cfg, m, line.kind);
            line.opus_band = receipts::opus_band(&line.codecs);
            line.fec_pts = FecPts::remote(&cfg, m, line.kind);
            line.red = remote_red(&cfg, m, &line.codecs);
            line.red_other = remote_red_other(&cfg, m, &line.codecs);
            line.xr = remote_xr(&cfg, m, &line.codecs);
            line.xr_blocks = remote_xr_blocks(&cfg, m, line.kind);
            line.ecn6679 = ecn_fb::remote_line(&cfg, m, ecn_ice);
            (line.ext, line.enc_ids) = remote_extmap(m, cfg.encrypt_ext);
            line.negotiated = true;
            read_ssrcs(line, m);
            if !line.sim.is_empty() {
                // The encodings the answer receives; without `a=simulcast`, only the first.
                let accepted = simulcast_rids(m, "recv");
                for (i, e) in line.sim.iter_mut().enumerate() {
                    e.active = match &accepted {
                        Some(list) => list.contains(&e.rid),
                        None => i == 0,
                    };
                }
            }
            if pending.new_lines.contains(&mid) {
                self.events.push_back(RtcEvent::MediaAdded(MediaAdded {
                    mid,
                    kind: line.kind,
                    direction: line.dir,
                }));
            }
        }
        self.key_sdes();
        self.tp_each(Rtc::key_sdes);
        self.after_negotiation(now);
        Ok(())
    }

    /// Accepts a remote offer and returns our answer.
    pub(crate) fn accept_offer(&mut self, now: Instant, offer: &str) -> Result<String, RtcErr> {
        let sdp = Sdp::parse(offer).map_err(err)?;
        if sdp.media.is_empty() {
            return Err(err("offer without media sections"));
        }
        // A remote offer replaces any of ours (glare: theirs wins here).
        self.pending = None;
        let sdes_offer = sdes::is_sdes_offer(&sdp);
        if self.negotiated && sdes_offer != self.sdes.active {
            return Err(err("the remote switched between SDES-SRTP and DTLS-SRTP"));
        }
        if sdes_offer && !self.cfg.sdes {
            return Err(err(
                "an SDES-SRTP offer (a=crypto): SDES is off (RtcConfig::enable_sdes_srtp)",
            ));
        }
        // ICE, or plain addresses (SIP endpoints), decided by the first offer.
        let plain = !transports::has_ice(&sdp);
        if self.negotiated && plain != self.xt.plain {
            return Err(err("the remote switched between ICE and plain addresses"));
        }
        if plain && self.conceal {
            return Err(err(
                "a plain (no-ICE) offer cannot be accepted while host candidates are concealed",
            ));
        }
        self.xt.plain = plain;
        // A transport per section without BUNDLE (or when ours is disabled).
        let in_use = rtcp_mux::sections_in_use(&sdp);
        let unbundled = if self.negotiated {
            if !self.unbundled() && in_use > 1 && !transports::bundles(&sdp) {
                return Err(err("the offer stopped bundling an established session"));
            }
            self.unbundled()
        } else {
            !transports::bundles(&sdp) || self.cfg.bundle == crate::types::BundlePolicy::Disabled
        };
        self.sdes.active = sdes_offer;
        if sdes_offer {
            if !unbundled {
                self.sdes.accept_offer(&sdp).map_err(err)?;
            }
            if let Some(m) = sdp
                .media
                .iter()
                .find(|m| m.port != 0 && m.kind != "application")
            {
                self.sdes.proto.clone_from(&m.proto);
            }
        }
        let two = if self.negotiated {
            self.ice.components() == 2
        } else {
            // RTCP on component 2 for an offer without rtcp-mux, when this side has an RTCP
            // socket; without one the answer keeps rtcp-mux as before (ADR-058).
            !rtcp_mux::muxed(&sdp) && self.rtcp.has_candidates()
        };
        if two && in_use > 1 && !unbundled {
            return Err(err(
                "a bundled offer without rtcp-mux must have one section in use",
            ));
        }
        if two {
            self.use_rtcp_component(now);
        }
        self.cryptex = self.cfg.cryptex && has_cryptex(&sdp);
        // DTLS runs for DTLS-SRTP, and for data channels next to SDES media.
        let setup = sdp
            .media
            .iter()
            .filter(|m| m.port != 0)
            .find_map(|m| m.get("setup"))
            .or_else(|| sdp.get("setup"));
        if self.dtls_role.is_none() && (!self.sdes.active || setup.is_some()) {
            // Latching without ICE answers `actpass` with `passive`: the remote (perhaps
            // behind a NAT) starts the handshake, which latches (ADR-082).
            let latch = self.latching() && setup == Some("actpass");
            self.dtls_role = Some(if setup == Some("active") || latch {
                Role::Server
            } else {
                Role::Client
            });
        }
        // Reject an offer that would grow the session past its media-line limit before any
        // of its sections is applied.
        let mut fresh = 0usize;
        for (i, m) in sdp.media.iter().enumerate() {
            if !matches!(m.kind.as_str(), "audio" | "video") {
                continue;
            }
            let mid = m
                .get("mid")
                .map_or_else(|| Mid::new(&i.to_string()), Mid::new);
            if self.app_mid.as_ref() == Some(&mid) {
                continue;
            }
            if self.media.iter().all(|l| l.mid != mid) {
                fresh += 1;
            }
        }
        if self.media.len().saturating_add(fresh) > MAX_SESSION_MEDIA {
            return Err(err("too many media lines in the session"));
        }
        let cfg = self.cfg.clone();
        let ecn_ice = self.ecn_ice_capable();
        let mut order = Vec::new();
        for m in &sdp.media {
            let mid = m
                .get("mid")
                .map_or_else(|| Mid::new(&order.len().to_string()), Mid::new);
            let kind = match m.kind.as_str() {
                "audio" => Some(MediaKind::Audio),
                "video" => Some(MediaKind::Video),
                _ => None,
            };
            if m.kind == "application" && m.proto.contains("SCTP") {
                // Data channels run over DTLS (in an SDES session too, in their section).
                let dtls = m.has("fingerprint") || sdp.has("fingerprint");
                // A mid is one section's (a media line's mid is not the application's).
                let taken = self.media.iter().any(|l| l.mid == mid);
                if (!self.sdes.active || dtls)
                    && !taken
                    && (self.app_mid.is_none() || self.app_mid == Some(mid))
                {
                    self.app_mid = Some(mid);
                    self.app_negotiated = m.port != 0;
                    if let Some(v) = m.get("max-message-size").and_then(|v| v.parse().ok()) {
                        self.remote_max_message = v;
                    }
                    order.push(Section::App(mid, m.port != 0));
                } else {
                    order.push(Section::Rejected(m.clone(), mid));
                }
                continue;
            }
            let Some(kind) = kind else {
                order.push(Section::Rejected(m.clone(), mid));
                continue;
            };
            if self.app_mid == Some(mid) {
                // The application section has this mid.
                order.push(Section::Rejected(m.clone(), mid));
                continue;
            }
            let remote_dir = m
                .attrs
                .iter()
                .find_map(|a| Direction::parse(&a.key))
                .unwrap_or(Direction::SendRecv);
            let idx = match self.media.iter().position(|l| l.mid == mid) {
                Some(i) => i,
                None => {
                    let line = MediaLine::new(mid, kind, Direction::SendRecv, None, None, &[]);
                    self.media.push(line);
                    if let Ok(n) = mid.as_str().parse::<usize>() {
                        self.next_mid = self.next_mid.max(n + 1);
                    }
                    self.media.len() - 1
                }
            };
            let line = &mut self.media[idx];
            let was_new = !line.negotiated;
            if m.port == 0 {
                line.stopped = true;
            }
            line.codecs = remote_codecs(&cfg, m, kind);
            line.opus_band = receipts::opus_band(&line.codecs);
            // A simulcast sender: receive the RIDs it declares (`a=rid:<id> send`).
            line.recv_rids = simulcast_rids(m, "send")
                .unwrap_or_default()
                .into_iter()
                .filter(|r| {
                    m.all("rid")
                        .any(|v| v.split_whitespace().take(2).eq([r.as_str(), "send"]))
                })
                .collect();
            line.fec_pts = FecPts::remote(&cfg, m, kind);
            line.red = remote_red(&cfg, m, &line.codecs);
            line.red_other = remote_red_other(&cfg, m, &line.codecs);
            line.xr = remote_xr(&cfg, m, &line.codecs);
            line.xr_blocks = remote_xr_blocks(&cfg, m, kind);
            line.ecn6679 = ecn_fb::remote_line(&cfg, m, ecn_ice);
            (line.ext, line.enc_ids) = remote_extmap(m, cfg.encrypt_ext);
            if cfg.ccfb
                && line
                    .codecs
                    .iter()
                    .any(|c| c.fb.iter().any(|f| f == FB_CCFB))
            {
                // The answer picks RFC 8888 over transport-wide feedback (as libwebrtc expects:
                // with both it keeps sending transport-wide feedback).
                for c in &mut line.codecs {
                    c.fb.retain(|f| f != "transport-cc");
                }
                line.ext.remove(Extension::TransportCc);
            }
            line.dir = if line.stopped || line.codecs.is_empty() {
                Direction::Inactive
            } else {
                line.want.intersect(remote_dir.reverse())
            };
            line.negotiated = true;
            read_ssrcs(line, m);
            if was_new && !line.codecs.is_empty() && !line.stopped {
                self.events.push_back(RtcEvent::MediaAdded(MediaAdded {
                    mid,
                    kind,
                    direction: line.dir,
                }));
            }
            order.push(Section::Line(mid));
        }
        if unbundled {
            let mids: Vec<Mid> = Self::remote_mids(&sdp)
                .into_iter()
                .filter(|m| {
                    self.app_mid == Some(*m)
                        || self
                            .media
                            .iter()
                            .any(|l| l.mid == *m && !l.codecs.is_empty())
                })
                .collect();
            self.split_transports(now, &mids, false);
            self.apply_split_transport(&sdp, true)?;
        } else if plain {
            self.apply_plain_bundled(&sdp)?;
        } else {
            self.apply_remote_transport(&sdp, true)?;
        }
        self.key_sdes();
        self.tp_each(Rtc::key_sdes);
        // Our lines must follow the offer's order.
        let answer = self.write_answer(&order);
        self.after_negotiation(now);
        Ok(answer)
    }

    /// ICE credentials, candidates, ICE-lite and the DTLS fingerprint of a remote description.
    fn apply_remote_transport(&mut self, sdp: &Sdp, is_offer: bool) -> Result<(), RtcErr> {
        let first = sdp.media.first();
        let get = |k: &str| {
            first
                .and_then(|m| sdp.media_or_session(m, k))
                .or_else(|| sdp.get(k))
        };
        let ufrag = get("ice-ufrag").ok_or_else(|| err("no a=ice-ufrag"))?;
        let pwd = get("ice-pwd").ok_or_else(|| err("no a=ice-pwd"))?;
        // SDES media has none; its data channels' section has (DTLS carries SCTP there).
        let fp = get("fingerprint").or_else(|| sdp.media.iter().find_map(|m| m.get("fingerprint")));
        if !self.sdes.active || fp.is_some() {
            let fp = fp.ok_or_else(|| err("no a=fingerprint"))?;
            let fp = Fingerprint::parse(fp).map_err(|e| err(format!("fingerprint: {e}")))?;
            if self.remote_fp.as_ref().is_some_and(|f| *f != fp) && self.dtls.is_some() {
                return Err(err("the remote DTLS fingerprint changed"));
            }
            self.remote_fp = Some(fp);
        }
        let creds = Credentials::new(ufrag, pwd);
        let restart = self.ice.remote_credentials().is_some_and(|c| *c != creds);
        if restart && is_offer {
            // The remote restarts ICE: so do we (RFC 8839 §4.4.1.1.1).
            let creds = self.restart_creds();
            self.ice.restart(creds, true);
        }
        self.ice.set_remote_credentials(creds);
        let renomination = get("ice-options")
            .is_some_and(|o| o.split_ascii_whitespace().any(|t| t == "renomination"));
        self.ice.set_remote_renomination(renomination);
        if sdp.has("ice-lite") {
            self.ice.set_remote_lite(true);
        } else if is_offer && !self.lite {
            self.ice.set_controlling(false);
        }
        let mut end = false;
        for m in &sdp.media {
            for c in m.all("candidate") {
                // Unusable lines (FQDNs, syntax) are skipped as browsers do.
                let _ = self.add_remote_candidate_line(&format!("candidate:{c}"));
            }
            end |= m.has("end-of-candidates");
        }
        if end || sdp.has("end-of-candidates") {
            self.ice.end_of_remote_candidates();
        }
        Ok(())
    }

    /// SDES-SRTP: (re)keys the SRTP contexts whose key the negotiation changed; a context
    /// whose key stayed keeps its state (rollover counters, replay window).
    fn key_sdes(&mut self) {
        if !self.sdes.active {
            return;
        }
        let (Some(local), Some(remote)) = (self.sdes.local.clone(), self.sdes.remote.clone())
        else {
            return;
        };
        let mut changed = false;
        if self.sdes.keyed_tx.as_ref() != Some(&local) {
            self.srtp_tx = local.context();
            self.sdes.keyed_tx = Some(local);
            changed = true;
        }
        if self.sdes.keyed_rx.as_ref() != Some(&remote) {
            self.srtp_rx = remote.context().map(|c| c.with_replay_window(512));
            self.sdes.keyed_rx = Some(remote);
            changed = true;
        }
        if changed {
            // The header protection goes onto the new contexts.
            self.srtp_enc_ids.clear();
        }
    }

    fn after_negotiation(&mut self, now: Instant) {
        self.negotiated = true;
        self.sdp_version += 1;
        let mut ext = ExtensionMap::new();
        for l in &self.media {
            for (id, e) in l.ext.iter() {
                if ext.get(id).is_none() && ext.id_of(e).is_none() {
                    ext.insert(id, e);
                }
            }
        }
        self.ext = ext;
        self.routes.clear();
        self.ccfb = self.cfg.ccfb
            && self
                .media
                .iter()
                .any(|l| !l.stopped && l.codecs.iter().any(|c| c.fb.iter().any(|f| f == FB_CCFB)));
        self.ecn6679_apply();
        for l in &mut self.media {
            if l.fec_send_scheme().is_none() {
                l.fec.enc = None;
                for e in &mut l.sim {
                    e.fec.enc = None;
                }
            }
            if (l.red.is_none() || self.cfg.opus_red.unwrap_or(0) == 0)
                && (l.red_other.is_empty() || self.cfg.audio_red.unwrap_or(0) == 0)
            {
                l.red_hist.clear();
            }
        }
        let mut enc_ids: Vec<u8> = Vec::new();
        for l in self.media.iter().filter(|l| !l.stopped) {
            for id in &l.enc_ids {
                if !enc_ids.contains(id) {
                    enc_ids.push(*id);
                }
            }
        }
        self.enc_ids = enc_ids;
        self.apply_srtp_options();
        self.tp_each(Rtc::apply_srtp_options);
        self.start_sctp(now);
        self.open_pending_channels(now);
    }

    fn write_sdp(&self, offer: bool) -> String {
        let (mut sdp, order) = self.sdp_head(offer);
        for (i, mid) in order.iter().enumerate() {
            if let Some((m, conn)) = self.offer_section(*mid, i, offer) {
                sdp.media.push(m);
                sdp.media_conn.push(conn);
            }
        }
        sdp.write()
    }

    /// [`write_sdp`](Self::write_sdp) with each section written by its own transport (no
    /// BUNDLE).
    fn write_sdp_tp(&mut self, offer: bool) -> String {
        if !self.tp_entry() {
            return self.write_sdp(offer);
        }
        let (mut sdp, order) = self.sdp_head(offer);
        for (i, mid) in order.iter().enumerate() {
            let k = self.tp_of_mid(*mid);
            if let Some((m, conn)) = self.with_tp(k, |s| s.offer_section(*mid, i, offer)) {
                sdp.media.push(m);
                sdp.media_conn.push(conn);
            }
        }
        sdp.write()
    }

    /// The session part of our offer (or of a description written like one) and the mids of
    /// its sections in order.
    fn sdp_head(&self, offer: bool) -> (Sdp, Vec<Mid>) {
        let mut sdp = Sdp {
            session_id: self.session_id,
            version: self.sdp_version,
            ..Sdp::default()
        };
        let mut order: Vec<Mid> = self.media.iter().map(|l| l.mid).collect();
        if let Some(a) = self.app_mid {
            // The application section goes where its mid sorts among ours (it was allocated
            // in sequence).
            let pos = order
                .iter()
                .position(|m| mid_order(m) > mid_order(&a))
                .unwrap_or(order.len());
            order.insert(pos, a);
        }
        let bundle: Vec<&str> = order
            .iter()
            .filter(|m| {
                self.media
                    .iter()
                    .find(|l| l.mid == **m)
                    .is_none_or(|l| !l.stopped)
            })
            .map(Mid::as_str)
            .collect();
        if self.rtcp_mux_attrs(offer).0 && !self.unbundled() {
            // No BUNDLE without rtcp-mux (RFC 8843 §9.1).
            sdp.attrs
                .push(Attr::kv("group", format!("BUNDLE {}", bundle.join(" "))));
        }
        sdp.attrs.push(Attr::kv("msid-semantic", " WMS *"));
        if self.lite {
            sdp.attrs.push(Attr::flag("ice-lite"));
        }
        if self.cfg.cryptex {
            // Session level, as Chrome writes it (RFC 9335 §6: it applies to the BUNDLE group).
            sdp.attrs.push(Attr::flag("cryptex"));
        }
        (sdp, order)
    }

    /// Section `i` (mid `mid`) of our offer, written by the current transport, and its `c=`
    /// address (without ICE).
    fn offer_section(
        &self,
        mid: Mid,
        i: usize,
        offer: bool,
    ) -> Option<(Media, Option<std::net::IpAddr>)> {
        let setup = if offer {
            "actpass"
        } else {
            self.setup_answer()
        };
        // Without BUNDLE every section carries its transport's candidates.
        let candidates = i == 0 || self.unbundled();
        let mut m = if Some(mid) == self.app_mid {
            self.app_section(mid, setup, candidates)
        } else {
            let l = self.media.iter().find(|l| l.mid == mid)?;
            self.line_section(l, setup, candidates, offer)
        };
        let conn = self.plain_fixup_media(&mut m);
        Some((m, conn))
    }

    fn write_answer(&mut self, order: &[Section]) -> String {
        let mut sdp = Sdp {
            session_id: self.session_id,
            version: self.sdp_version,
            ..Sdp::default()
        };
        let mut bundle = Vec::new();
        for s in order {
            match s {
                Section::App(m, true) => bundle.push(m.as_str().to_owned()),
                Section::Line(m)
                    if self
                        .media
                        .iter()
                        .find(|l| l.mid == *m)
                        .is_some_and(|l| !l.stopped && !l.codecs.is_empty()) =>
                {
                    bundle.push(m.as_str().to_owned());
                }
                _ => {}
            }
        }
        if self.ice.components() == 1 && !self.unbundled() {
            sdp.attrs
                .push(Attr::kv("group", format!("BUNDLE {}", bundle.join(" "))));
        }
        sdp.attrs.push(Attr::kv("msid-semantic", " WMS *"));
        if self.lite {
            sdp.attrs.push(Attr::flag("ice-lite"));
        }
        if self.cryptex {
            sdp.attrs.push(Attr::flag("cryptex"));
        }
        let setup = self.setup_answer();
        let mut first = true;
        let all = self.unbundled();
        for s in order {
            let sec = match s {
                Section::App(mid, true) => {
                    let k = self.tp_of_mid(*mid);
                    let (m, conn) = self.with_tp(k, |s| {
                        let mut m = s.app_section(*mid, setup, first || all);
                        let c = s.plain_fixup_media(&mut m);
                        (m, c)
                    });
                    sdp.media_conn.resize(sdp.media.len(), None);
                    sdp.media_conn.push(conn);
                    m
                }
                Section::App(mid, false) => rejected(
                    &Media {
                        kind: "application".into(),
                        port: 0,
                        proto: "UDP/DTLS/SCTP".into(),
                        fmts: vec!["webrtc-datachannel".into()],
                        attrs: Vec::new(),
                    },
                    *mid,
                ),
                Section::Rejected(m, mid) => rejected(m, *mid),
                Section::Line(mid) => match self.media.iter().position(|l| l.mid == *mid) {
                    Some(i) if !self.media[i].stopped && !self.media[i].codecs.is_empty() => {
                        let k = self.tp_of_mid(*mid);
                        let (m, conn) = self.with_tp(k, |s| {
                            let mut m = s.line_section(&s.media[i], setup, first || all, false);
                            let c = s.plain_fixup_media(&mut m);
                            (m, c)
                        });
                        sdp.media_conn.resize(sdp.media.len(), None);
                        sdp.media_conn.push(conn);
                        m
                    }
                    Some(i) => rejected(
                        &Media {
                            kind: self.media[i].kind.as_str().into(),
                            port: 0,
                            proto: self.media_proto(),
                            fmts: vec!["0".into()],
                            attrs: Vec::new(),
                        },
                        *mid,
                    ),
                    None => continue,
                },
            };
            if sec.port != 0 {
                first = false;
            }
            sdp.media.push(sec);
        }
        sdp.write()
    }

    /// The extensions an offer also offers RFC 6904 encrypted, with their ids (the same in
    /// every section of the BUNDLE): those a line has in the clear, the ones that say most
    /// about the media or the session first, on the one-byte ids no line uses (5 with our
    /// default maps; never the two-byte form, which not every receiver takes).
    fn encrypted_offer(&self) -> Vec<(u8, Extension)> {
        const ORDER: [Extension; 6] = [
            Extension::AudioLevel,
            Extension::Mid,
            Extension::RtpStreamId,
            Extension::RepairedRtpStreamId,
            Extension::VideoOrientation,
            Extension::PlayoutDelay,
        ];
        if !self.cfg.encrypt_ext {
            return Vec::new();
        }
        let lines = || self.media.iter().filter(|l| !l.stopped);
        let mut free = (1..=14u8)
            .filter(|id| lines().all(|l| l.ext.get(*id).is_none() && !l.enc_ids.contains(id)));
        let mut out = Vec::new();
        for e in ORDER {
            let clear = lines().any(|l| l.ext.id_of(e).is_some_and(|i| !l.enc_ids.contains(&i)));
            if clear {
                match free.next() {
                    Some(id) => out.push((id, e)),
                    None => break,
                }
            }
        }
        out
    }

    fn setup_answer(&self) -> &'static str {
        match self.dtls_role {
            Some(Role::Server) => "passive",
            _ => "active",
        }
    }

    /// The media protocol of our sections.
    fn media_proto(&self) -> String {
        if self.sdes.active {
            self.sdes.proto.clone()
        } else {
            "UDP/TLS/RTP/SAVPF".into()
        }
    }

    fn transport_attrs(&self, attrs: &mut Vec<Attr>, setup: &str, candidates: bool, offer: bool) {
        self.transport_attrs_of(attrs, setup, candidates, offer, false);
    }

    /// [`transport_attrs`](Self::transport_attrs) of a media section, or of the application
    /// section (`app`: DTLS even next to SDES media).
    fn transport_attrs_of(
        &self,
        attrs: &mut Vec<Attr>,
        setup: &str,
        candidates: bool,
        offer: bool,
        app: bool,
    ) {
        // Without ICE the section's own address and port say where media goes.
        let candidates = candidates && !self.xt.plain;
        if !self.xt.plain {
            let c = self.ice.local_credentials();
            attrs.push(Attr::kv("ice-ufrag", c.ufrag.clone()));
            attrs.push(Attr::kv("ice-pwd", c.pwd.clone()));
            let mut opts = String::from("trickle");
            if self.cfg.ice_renomination {
                opts.push_str(" renomination");
            }
            // RFC 6679 §6.4: with the "ice" ECN initiation offered or answered (ADR-086).
            let ecn_ice = if offer {
                self.cfg.ecn != crate::types::EcnMarking::Off && self.ecn_ice_capable()
            } else {
                self.ecn_ice_negotiated()
            };
            if ecn_ice {
                opts.push_str(" rtp+ecn");
            }
            attrs.push(Attr::kv("ice-options", opts));
        }
        if self.sdes.active && !app {
            // SDES: the keys themselves, no DTLS (RFC 4568).
            let lines = if offer {
                &self.sdes.offered[..]
            } else {
                self.sdes.local.as_slice()
            };
            for c in lines {
                attrs.push(Attr::kv("crypto", c.to_attr()));
            }
        } else {
            attrs.push(Attr::kv(
                "fingerprint",
                fingerprint_sdp(&self.identity.fingerprint()),
            ));
            attrs.push(Attr::kv("setup", setup));
        }
        if candidates {
            // A `Negotiate` offer signals component 2 before the agent has it.
            let extra = if offer && self.ice.components() == 1 && self.offers_rtcp_component() {
                self.rtcp.candidates()
            } else {
                &[]
            };
            for c in self.ice.local_candidates().iter().chain(extra) {
                if c.kind() == akio_ice::CandidateKind::PeerReflexive {
                    continue;
                }
                let s = c.to_sdp();
                attrs.push(Attr::kv(
                    "candidate",
                    s.strip_prefix("candidate:").unwrap_or(&s).to_owned(),
                ));
            }
            attrs.push(Attr::flag("end-of-candidates"));
        }
    }

    fn app_section(&self, mid: Mid, setup: &str, candidates: bool) -> Media {
        let mut attrs = Vec::new();
        self.transport_attrs_of(&mut attrs, setup, candidates, false, true);
        attrs.push(Attr::kv("mid", mid.as_str()));
        attrs.push(Attr::kv("sctp-port", "5000"));
        attrs.push(Attr::kv("max-message-size", MAX_MESSAGE_SIZE.to_string()));
        Media {
            kind: "application".into(),
            port: 9,
            proto: "UDP/DTLS/SCTP".into(),
            fmts: vec!["webrtc-datachannel".into()],
            attrs,
        }
    }

    fn line_section(&self, l: &MediaLine, setup: &str, candidates: bool, offer: bool) -> Media {
        let mut attrs = Vec::new();
        self.transport_attrs(&mut attrs, setup, candidates, offer);
        attrs.push(Attr::kv("mid", l.mid.as_str()));
        for (id, e) in l.ext.iter() {
            let enc = if l.enc_ids.contains(&id) {
                format!("{ENCRYPT_URI} ")
            } else {
                String::new()
            };
            attrs.push(Attr::kv("extmap", format!("{id} {enc}{}", e.uri())));
        }
        if offer {
            // RFC 6904 §4: extensions offered encrypted too (the answer picks one).
            for (id, e) in self.encrypted_offer() {
                if l.ext.id_of(e).is_some_and(|i| !l.enc_ids.contains(&i)) {
                    attrs.push(Attr::kv(
                        "extmap",
                        format!("{id} {ENCRYPT_URI} {}", e.uri()),
                    ));
                }
            }
        }
        let dir = if offer { l.want } else { l.dir };
        attrs.push(Attr::flag(dir.as_str()));
        attrs.push(Attr::kv("msid", format!("{} {}", l.stream_id, l.track_id)));
        let (mux, rtcp) = self.rtcp_mux_attrs(offer);
        if rtcp {
            // RFC 3605: RTCP's own port; the actual addresses are component 2's candidates.
            attrs.push(Attr::kv("rtcp", "9 IN IP4 0.0.0.0"));
        }
        if mux {
            attrs.push(Attr::flag("rtcp-mux"));
        }
        attrs.push(Attr::flag("rtcp-rsize"));
        let mut fmts = Vec::new();
        // RFC 8888 is per section: libwebrtc wants it on every payload type (RTX, FEC too).
        let ccfb = l.codecs.iter().any(|c| c.fb.iter().any(|f| f == FB_CCFB));
        let ccfb_fb = |attrs: &mut Vec<Attr>, pt: u8| {
            if ccfb {
                attrs.push(Attr::kv("rtcp-fb", format!("{pt} {FB_CCFB}")));
            }
        };
        for c in &l.codecs {
            if let Some(&(r, _)) = l.red_other.iter().find(|r| r.1 == c.pt) {
                fmts.push(r.to_string());
                attrs.push(Attr::kv("rtpmap", format!("{r} red/{}", c.clock)));
                ccfb_fb(&mut attrs, r);
                attrs.push(Attr::kv("fmtp", format!("{r} {}/{}", c.pt, c.pt)));
            }
            if let (Codec::Opus, Some(r)) = (c.codec, l.red) {
                // Opus RED before Opus: libwebrtc sends RED only when the remote description
                // lists it before the codec it carries (Chrome's own offers list it after
                // Opus, asking for plain Opus).
                fmts.push(r.to_string());
                attrs.push(Attr::kv("rtpmap", format!("{r} red/48000/2")));
                ccfb_fb(&mut attrs, r);
                attrs.push(Attr::kv("fmtp", format!("{r} {}/{}", c.pt, c.pt)));
            }
            fmts.push(c.pt.to_string());
            let ch = c.channels.map(|n| format!("/{n}")).unwrap_or_default();
            attrs.push(Attr::kv(
                "rtpmap",
                format!("{} {}/{}{ch}", c.pt, c.codec.name(), c.clock),
            ));
            for fb in &c.fb {
                attrs.push(Attr::kv("rtcp-fb", format!("{} {fb}", c.pt)));
            }
            let fmtp = local_fmtp(c);
            if !fmtp.is_empty() {
                attrs.push(Attr::kv("fmtp", format!("{} {fmtp}", c.pt)));
            }
            if let Some(r) = c.rtx {
                fmts.push(r.to_string());
                attrs.push(Attr::kv("rtpmap", format!("{r} rtx/{}", c.clock)));
                ccfb_fb(&mut attrs, r);
                attrs.push(Attr::kv("fmtp", format!("{r} apt={}", c.pt)));
            }
        }
        let f = l.fec_pts;
        if !l.codecs.is_empty() {
            if let Some(r) = f.red {
                fmts.push(r.to_string());
                attrs.push(Attr::kv("rtpmap", format!("{r} red/90000")));
                ccfb_fb(&mut attrs, r);
                if let Some(x) = f.red_rtx {
                    fmts.push(x.to_string());
                    attrs.push(Attr::kv("rtpmap", format!("{x} rtx/90000")));
                    ccfb_fb(&mut attrs, x);
                    attrs.push(Attr::kv("fmtp", format!("{x} apt={r}")));
                }
            }
            if let Some(u) = f.ulpfec {
                fmts.push(u.to_string());
                attrs.push(Attr::kv("rtpmap", format!("{u} ulpfec/90000")));
                ccfb_fb(&mut attrs, u);
            }
            if let Some(x) = f.flexfec {
                fmts.push(x.to_string());
                attrs.push(Attr::kv("rtpmap", format!("{x} flexfec-03/90000")));
                if l.codecs
                    .iter()
                    .any(|c| c.fb.iter().any(|f| f == "transport-cc"))
                {
                    attrs.push(Attr::kv("rtcp-fb", format!("{x} transport-cc")));
                }
                ccfb_fb(&mut attrs, x);
                attrs.push(Attr::kv("fmtp", format!("{x} repair-window=10000000")));
            }
            let mut xr: Vec<&str> = Vec::new();
            if self.cfg.xr && (offer || l.xr) {
                xr.push("rcvr-rtt=all");
            }
            let blocks = if offer {
                line_xr_blocks(self.cfg.xr_blocks, l.kind)
            } else {
                l.xr_blocks
            };
            xr.extend(blocks.sdp_formats());
            // RFC 6679 (ADR-082): ECN-capable RTP and the XR ECN summary.
            let ecn = ecn_fb::local_line(&self.cfg, offer, l.ecn6679, self.ecn_ice_capable());
            if let Some((v, sum)) = &ecn {
                attrs.push(Attr::kv("ecn-capable-rtp", v.clone()));
                if *sum {
                    xr.push(ecn_fb::XR_ECN_SUM);
                }
            }
            if !xr.is_empty() {
                attrs.push(Attr::kv("rtcp-xr", xr.join(" ")));
            }
        }
        if dir.sends() && !l.sim.is_empty() {
            // RFC 8853: the encodings by RID (no SSRCs are signaled, as browsers do).
            let rids: Vec<&str> = l
                .sim
                .iter()
                .filter(|e| offer || e.active)
                .map(|e| e.rid.as_str())
                .collect();
            for r in &rids {
                attrs.push(Attr::kv("rid", format!("{r} send")));
            }
            attrs.push(Attr::kv("simulcast", format!("send {}", rids.join(";"))));
        } else if dir.sends() {
            let ssrc = l.send.ssrc();
            let rtx = l
                .send
                .rtx_ssrc()
                .filter(|_| l.codecs.iter().any(|c| c.rtx.is_some()));
            if let Some(rtx) = rtx {
                attrs.push(Attr::kv("ssrc-group", format!("FID {ssrc} {rtx}")));
            }
            let fec = f.flexfec.map(|_| l.fec_send.ssrc());
            if let Some(fec) = fec {
                attrs.push(Attr::kv("ssrc-group", format!("FEC-FR {ssrc} {fec}")));
            }
            let mut ssrcs = vec![ssrc];
            ssrcs.extend(rtx);
            ssrcs.extend(fec);
            for s in ssrcs {
                attrs.push(Attr::kv("ssrc", format!("{s} cname:{}", self.cname)));
                attrs.push(Attr::kv(
                    "ssrc",
                    format!("{s} msid:{} {}", l.stream_id, l.track_id),
                ));
            }
        }
        if !offer && dir.receives() && !l.recv_rids.is_empty() {
            for r in &l.recv_rids {
                attrs.push(Attr::kv("rid", format!("{r} recv")));
            }
            attrs.push(Attr::kv(
                "simulcast",
                format!("recv {}", l.recv_rids.join(";")),
            ));
        }
        if fmts.is_empty() {
            fmts.push("0".into());
        }
        Media {
            kind: l.kind.as_str().into(),
            port: if l.stopped { 0 } else { 9 },
            proto: self.media_proto(),
            fmts,
            attrs,
        }
    }

    // ---- data channels ----

    fn start_sctp(&mut self, now: Instant) {
        if let Some(k) = self.tp_redirect_app() {
            return self.with_tp(k, |s| s.start_sctp(now));
        }
        // Next to SDES media, `dtls_connected` says the SDP keys are in place: SCTP waits
        // for the DTLS handshake.
        if self.sctp.is_some()
            || !self.app_negotiated
            || !self.dtls_connected
            || (self.sdes.active && !self.dtls_up)
        {
            return;
        }
        let client = self.dtls_role == Some(Role::Client);
        let cfg = SctpConfig::new(client)
            .with_mtu(SCTP_MTU)
            .with_max_message_size(self.remote_max_message)
            .with_max_receive_message_size(MAX_MESSAGE_SIZE)
            .with_max_buffered_amount(self.cfg.sctp_max_buffered)
            .with_scheduler(self.cfg.sctp_scheduler.to_sctp());
        let mut a = Association::new(cfg, now);
        if client {
            a.connect(now);
        }
        self.sctp = Some(a);
    }

    fn open_pending_channels(&mut self, now: Instant) {
        let Some(sctp) = self.sctp.as_mut() else {
            return;
        };
        let mut ids: Vec<ChannelId> = self
            .channels
            .iter()
            .filter(|(_, c)| c.stream.is_none())
            .map(|(id, _)| *id)
            .collect();
        ids.sort_by_key(|i| i.0);
        for id in ids {
            let Some(ch) = self.channels.get_mut(&id) else {
                continue;
            };
            match sctp.open_channel(now, ch.cfg.to_sctp()) {
                Ok(s) => {
                    ch.stream = Some(s);
                    self.by_stream.insert(s, id);
                }
                Err(e) => {
                    akio_log::debug!(target: "akio_webrtc", "open channel: {e}");
                    self.channels.remove(&id);
                }
            }
        }
    }

    /// Sends a data channel message; `Ok(false)` when its buffer is full.
    pub(crate) fn send_channel(
        &mut self,
        now: Instant,
        id: ChannelId,
        data: &[u8],
        binary: bool,
    ) -> Result<Option<bool>, RtcErr> {
        let Some(stream) = self.channels.get(&id).and_then(|c| c.stream) else {
            return Ok(None);
        };
        let Some(sctp) = self.sctp.as_mut() else {
            return Ok(None);
        };
        match sctp.send(now, stream, data, binary) {
            Ok(b) => Ok(Some(b)),
            Err(akio_sctp::Error::UnknownChannel(_) | akio_sctp::Error::ChannelClosed(_)) => {
                Ok(None)
            }
            Err(e) => Err(err(e.to_string())),
        }
    }

    // ---- media ----

    /// The negotiated payload type of `codec` on `mid` (a line that can send).
    pub(crate) fn payload_type(&self, mid: Mid, codec: Codec) -> Option<Pt> {
        let l = self.media.iter().find(|l| l.mid == mid)?;
        l.codecs
            .iter()
            .find(|c| c.codec == codec)
            .map(|c| Pt::from(c.pt))
    }

    /// Packetizes and sends one sample, on simulcast encoding `rid` of a simulcast line.
    /// `Ok(false)`: no such sending line or encoding. On a simulcast line `rid` `None` is the
    /// first encoding; an encoding the answer did not accept drops the sample.
    pub(crate) fn write_media(
        &mut self,
        now: Instant,
        mid: Mid,
        rid: Option<&str>,
        pt: Pt,
        time: MediaTime,
        data: &[u8],
    ) -> Result<bool, RtcErr> {
        if let Some(k) = self.tp_redirect(mid) {
            return self.with_tp(k, |s| s.write_media(now, mid, rid, pt, time, data));
        }
        let Some(idx) = self.media.iter().position(|l| l.mid == mid) else {
            return Ok(false);
        };
        let line = &mut self.media[idx];
        if line.stopped || !(line.dir.sends() || !line.negotiated && line.want.sends()) {
            return Ok(false);
        }
        let enc = match (line.sim.is_empty(), rid) {
            (true, None) => None,
            (true, Some(_)) => return Ok(false),
            (false, None) => Some(0),
            (false, Some(r)) => match line.sim.iter().position(|e| e.rid == r) {
                Some(i) => Some(i),
                None => return Ok(false),
            },
        };
        let Some((codec_kind, codec_pt, codec_clock)) =
            line.codec(pt.get()).map(|c| (c.codec, c.pt, c.clock))
        else {
            return Err(err(format!(
                "payload type {} not negotiated on {mid}",
                pt.get()
            )));
        };
        if enc.is_some_and(|i| !line.sim[i].active) {
            return Ok(true); // not accepted by the answer: dropped
        }
        if !(self.srtp_tx.is_some() && self.ice.send_pair().is_some()) {
            return Ok(true); // not connected yet: dropped
        }
        let ts = time.ticks_at(codec_clock) as u32;
        let line_kind = line.kind;
        let has_mid = line.ext.id_of(Extension::Mid).is_some();
        let has_rid = line.ext.id_of(Extension::RtpStreamId).is_some();
        let has_rrid = line.ext.id_of(Extension::RepairedRtpStreamId).is_some();
        let twcc_id = line.ext.id_of(Extension::TransportCc);
        let ast_id = line.ext.id_of(Extension::AbsSendTime);
        let (has_twcc, has_ast) = (twcc_id.is_some(), ast_id.is_some());
        // FEC: ULPFEC wraps every packet in RED (each simulcast encoding on its own);
        // FlexFEC goes on a stream of its own (per simulcast encoding). RED without FEC wraps
        // the media alone.
        let scheme = line.fec_send_scheme();
        let fp = line.fec_pts;
        let red = match scheme {
            Some(FecScheme::Ulpfec) => fp.red.zip(fp.ulpfec),
            _ if fp.ulpfec.is_none() && fp.flexfec.is_none() => {
                fp.red.filter(|_| line.negotiated).map(|r| (r, 0))
            }
            _ => None,
        };
        let nack = line
            .codec(pt.get())
            .is_some_and(|c| c.fb.iter().any(|f| f == "nack"));
        let rtt = line.rtt();
        if let Some(sc) = scheme {
            let (send, fec) = line.fec_of(enc);
            if fec.enc.is_none() {
                let mut e = FecEncoder::new(sc, send.ssrc(), 0);
                if sc == FecScheme::Ulpfec {
                    e.set_ulp_level0(self.cfg.ulpfec_level0);
                }
                fec.enc = Some(e);
            }
            let pol = fec
                .policy
                .get_or_insert_with(|| akio_rtp::fec::ProtectionPolicy::new(nack));
            pol.set_nack(nack);
            if let Some(r) = rtt {
                pol.set_rtt(r);
            }
            // The first frame after a pause of more than a second is measured again, on the
            // stream as it ran before the pause: measured at `now`, a paused stream (or a report
            // during the pause) has no frames to protect, and the frames that follow would go
            // out unprotected until the next evaluation (ADR-241).
            let resumed = pol
                .last_frame()
                .is_some_and(|t| now.saturating_duration_since(t) > FEC_EVALUATION);
            if resumed
                || fec
                    .evaluated
                    .is_none_or(|t| now.saturating_duration_since(t) >= FEC_EVALUATION)
            {
                fec.evaluated = Some(now);
                let prot = if resumed {
                    bounded(&self.cfg, pol.resumed_protection(now))
                } else {
                    fec_protection(&self.cfg, pol, now)
                };
                if let Some(e) = fec.enc.as_mut() {
                    e.set_protection(prot);
                }
            }
        }
        // Audio RED (Opus, or the RED payload type of this codec): its payload type and the
        // earlier packets that go with each.
        let audio_red = match (line.red, self.cfg.opus_red) {
            (Some(r), Some(n)) if n > 0 && line.negotiated && codec_kind == Codec::Opus => {
                Some((r, usize::from(n)))
            }
            _ => match (
                line.red_other.iter().find(|r| r.1 == codec_pt),
                self.cfg.audio_red,
            ) {
                (Some(&(r, _)), Some(n)) if n > 0 && line.negotiated => Some((r, usize::from(n))),
                _ => None,
            },
        };
        if audio_red.is_some() && line.red_hist_pt != Some(codec_pt) {
            // Redundancy is of the same codec.
            line.red_hist.clear();
            line.red_hist_pt = Some(codec_pt);
        }
        line.last_pt = Some(red.map_or(codec_pt, |(r, _)| r));
        let MediaLine {
            ext: map,
            send,
            packetizers,
            sim,
            fec_send,
            fec,
            red_hist,
            ..
        } = line;
        let (send, packetizers, rid, fec_state, fec_stream) = match enc {
            Some(i) => {
                let e = &mut sim[i];
                (
                    &mut e.send,
                    &mut e.packetizers,
                    Some(e.rid.as_str()),
                    &mut e.fec,
                    &mut e.fec_send,
                )
            }
            None => (send, packetizers, None, fec, fec_send),
        };
        let FecSend {
            enc: fec_enc,
            policy: fec_policy,
            depack,
            ..
        } = fec_state;
        let fec_policy = fec_policy.as_mut().filter(|_| scheme.is_some());
        let pk = packetizers
            .entry(codec_pt)
            .or_insert_with(|| akio_rtp::codec::packetizer(codec_kind.rtp()));
        let payloads = pk.packetize(RTP_PAYLOAD_MTU, data);
        // Send-time extensions are placeholders, filled as each packet leaves.
        let ext_of = |rid: Option<&str>| {
            let mut ext = ExtensionValues::default();
            if has_mid {
                ext.mid = Some(mid.as_str().to_owned());
            }
            if has_rid {
                ext.rid = rid.map(str::to_owned);
            }
            if has_ast {
                ext.abs_send_time = Some(0);
            }
            ext.transport_cc = has_twcc.then_some(0);
            ext
        };
        // Only FEC (key frames' own protection) needs to know.
        let keyframe = scheme.is_some() && line_kind == MediaKind::Video && {
            if depack.as_ref().is_none_or(|(p, _)| *p != codec_pt) {
                *depack = Some((codec_pt, akio_rtp::codec::depacketizer(codec_kind.rtp())));
            }
            let first = payloads.first().map_or(&[][..], |(p, _)| p.as_slice());
            depack.as_ref().is_some_and(|(_, d)| d.is_keyframe(first))
        };
        let media_bytes: usize = payloads.iter().map(|(p, _)| p.len()).sum();
        let n_packets = payloads.len();
        // (packet, is FEC)
        let mut out: Vec<(Vec<u8>, bool)> = Vec::with_capacity(payloads.len() + 1);
        // The media packets of a frame share their extension values (the MID and RID strings
        // included): built once, not per packet.
        let ext = ext_of(rid);
        for (p, marker) in payloads {
            let raw = match (red, audio_red) {
                (Some((red_pt, _)), _) => {
                    let mut q = Vec::with_capacity(1 + p.len());
                    q.push(codec_pt);
                    q.extend_from_slice(&p);
                    send.write(now, red_pt, marker, ts, &q, &ext, map)
                }
                (None, Some((red_pt, n))) => {
                    let q = opus_red_payload(red_hist, codec_pt, ts, &p, n);
                    send.write(now, red_pt, marker, ts, &q, &ext, map)
                }
                (None, None) => send.write(now, codec_pt, marker, ts, &p, &ext, map),
            };
            let fec = match fec_enc.as_mut().filter(|_| scheme.is_some()) {
                Some(fe) => {
                    let plain = match red {
                        Some(_) => akio_rtp::fec::red::unwrap_primary(&raw),
                        None => Some(raw.clone()),
                    };
                    plain.map_or_else(Vec::new, |pl| fe.push_frame(&pl, marker, keyframe))
                }
                None => Vec::new(),
            };
            out.push((raw, false));
            for f in fec {
                // ULPFEC is a packet of the media stream: with the encoding's RID; FlexFEC
                // names the encoding it repairs (RFC 8852).
                let mut fec_ext = ext_of(red.and(rid));
                if red.is_none() && has_rrid {
                    fec_ext.rrid = rid.map(str::to_owned);
                }
                let raw = match (red, fp.flexfec) {
                    (Some((red_pt, ulp_pt)), _) => {
                        let mut q = Vec::with_capacity(1 + f.len());
                        q.push(ulp_pt);
                        q.extend_from_slice(&f);
                        send.write(now, red_pt, false, ts, &q, &fec_ext, map)
                    }
                    (None, Some(flex_pt)) => {
                        fec_stream.write(now, flex_pt, false, ts, &f, &fec_ext, map)
                    }
                    (None, None) => continue,
                };
                out.push((raw, true));
            }
        }
        if let Some(pol) = fec_policy {
            pol.on_frame(now, n_packets, media_bytes, keyframe);
        }
        let class = if line_kind == MediaKind::Audio {
            pacing::Class::Audio
        } else {
            pacing::Class::Media
        };
        for (raw, fec) in out {
            let q = pacing::Queued {
                raw,
                twcc: twcc_id,
                ast: ast_id,
                fec,
                at: now,
                tp: 0,
                protected: None,
            };
            self.send_rtp(now, class, q);
        }
        if self.next_rtcp.is_none() {
            self.next_rtcp = Some(now + Duration::from_millis(100));
        }
        self.send_probes(now);
        Ok(true)
    }

    /// Asks the remote sender of `mid` for a keyframe. `false`: no such line.
    pub(crate) fn request_keyframe(
        &mut self,
        now: Instant,
        mid: Mid,
        kind: KeyframeRequestKind,
    ) -> bool {
        self.request_keyframe_of(now, mid, None, kind)
    }

    /// A keyframe request for the streams of `mid`, or with `rid` only for the simulcast
    /// encoding `rid` (`false` if no stream of that RID has arrived yet).
    pub(crate) fn request_keyframe_of(
        &mut self,
        now: Instant,
        mid: Mid,
        rid: Option<&str>,
        kind: KeyframeRequestKind,
    ) -> bool {
        let Some(idx) = self.media.iter().position(|l| l.mid == mid) else {
            return false;
        };
        let mut targets: Vec<u32> = self
            .recv
            .iter()
            .filter(|(s, r)| {
                r.line == idx
                    && self.routes.get(s).is_none_or(|x| x.repairs.is_none())
                    && rid.is_none_or(|w| r.rid.as_deref() == Some(w))
            })
            .map(|(s, _)| *s)
            .collect();
        if rid.is_some() && targets.is_empty() {
            return false;
        }
        if targets.is_empty() {
            targets = self.media[idx].remote_ssrcs.clone();
            let l = &self.media[idx];
            targets.retain(|s| !l.remote_rtx.contains_key(s) && !l.remote_fec.contains_key(s));
        }
        // The application's request is outstanding for these streams (ADR-092 update).
        for t in &targets {
            if let Some(r) = self.recv.get_mut(t) {
                r.keyframe.asked(now);
            }
        }
        let line = &mut self.media[idx];
        let sender = line.send.ssrc();
        let mut pkts = Vec::new();
        for t in targets {
            pkts.push(match kind {
                KeyframeRequestKind::Pli => Rtcp::Pli {
                    sender_ssrc: sender,
                    media_ssrc: t,
                },
                KeyframeRequestKind::Fir => {
                    line.fir_seq = line.fir_seq.wrapping_add(1);
                    Rtcp::Fir {
                        sender_ssrc: sender,
                        entries: vec![(t, line.fir_seq)],
                    }
                }
            });
        }
        if !pkts.is_empty() {
            self.send_rtcp(&pkts);
        }
        true
    }

    fn send_rtcp(&mut self, pkts: &[Rtcp]) {
        if let Some(k) = self.tp_redirect_rtcp(pkts) {
            return self.with_tp(k, |s| s.send_rtcp(pkts));
        }
        // Without rtcp-mux: on component 2, with its own DTLS keys (RFC 5764 §4.1) or the
        // SDES keys.
        let split = self.ice.components() == 2;
        let path = if split {
            self.ice.send_pair_of(2)
        } else {
            self.ice.send_pair()
        };
        let tx = if split && !self.sdes.active {
            self.rtcp.srtcp_tx.as_mut()
        } else {
            self.srtp_tx.as_mut()
        };
        let (Some(tx), Some((src, dest))) = (tx, path) else {
            return;
        };
        let raw = akio_rtp::write_compound(pkts);
        if let Ok(out) = tx.protect_rtcp(&raw) {
            self.stats.bytes_sent += out.len() as u64;
            self.transmits.push_back((src, dest, out, 0));
        }
    }

    // ---- input ----

    /// One received datagram from `source`, which arrived on the local address `destination`.
    /// The ECN codepoint (RFC 3168) the next datagram given to
    /// [`handle_receive`](Self::handle_receive) arrived with; reported in RFC 8888 feedback.
    pub(crate) fn set_rx_ecn(&mut self, ecn: u8) {
        self.rx_ecn = ecn & 3;
    }

    pub(crate) fn handle_receive(
        &mut self,
        now: Instant,
        source: SocketAddr,
        destination: SocketAddr,
        data: &[u8],
    ) {
        if !self.alive {
            return;
        }
        if self.tp_entry() {
            let k = self.tp_demux(source, destination, data);
            if k != 0 {
                self.with_tp(k, |s| s.handle_receive(now, source, destination, data));
                self.cc_apply();
                return;
            }
        }
        let Some(&b) = data.first() else { return };
        if self.xt.plain && self.latching() {
            self.latch_rx = Some((source, destination));
        }
        // Component 2 (RTCP without rtcp-mux): what arrives on its local addresses.
        let rtcp_comp = self.ice.components() == 2 && self.rtcp.is_local(destination);
        match b {
            0..=3 => {
                if self.cfg.ecn != crate::types::EcnMarking::Off {
                    // Answers RFC 6679's ECN checks with the codepoint (ADR-086).
                    self.ice
                        .handle_receive_ecn(now, source, destination, data, self.rx_ecn);
                } else {
                    self.ice.handle_receive(now, source, destination, data);
                }
            }
            20..=63 if rtcp_comp => {
                if self.sdes.active {
                } else if self.dtls_latching(now, 2, source, destination) {
                    // As below, on component 2's own handshake (ADR-086).
                    self.latch_dtls(now, 2, source, destination, data);
                } else {
                    self.rtcp_dtls_input(now, source, destination, data);
                }
            }
            20..=63 if self.dtls_latching(now, 1, source, destination) => {
                // From an address the endpoint routes here (a cookie exchange went there)
                // but the pair is not on yet: the handshake latches first (ADR-082).
                self.latch_dtls(now, 1, source, destination, data);
            }
            20..=63 => {
                if self.remote_addr.is_none() {
                    self.remote_addr = Some(source);
                    self.remote_local = Some(destination);
                }
                self.handle_dtls(now, Some(data));
            }
            128..=191 => {
                self.stats.bytes_received += data.len() as u64;
                self.stats.packets_received += 1;
                if akio_rtp::is_rtcp(data) {
                    self.handle_rtcp(now, data, rtcp_comp);
                } else if !rtcp_comp {
                    self.handle_rtp(now, data);
                }
            }
            _ => {}
        }
        self.rx_ecn = 0;
        self.latch_rx = None;
        self.cc_apply();
        self.pump(now);
    }

    pub(crate) fn handle_timeout(&mut self, now: Instant) {
        if !self.alive {
            return;
        }
        if self.tp_entry() {
            self.tp_each(|s| s.tp_handle_timeout(now));
        }
        self.ice.handle_timeout(now);
        self.consent_failed(now);
        self.latch_expire(now);
        self.keepalive(now);
        let mut failed = [false; 2];
        for (i, d) in [self.dtls.as_mut(), self.rtcp.dtls.as_mut()]
            .into_iter()
            .enumerate()
        {
            let Some(d) = d else { continue };
            if d.poll_timeout().is_some_and(|t| t <= now) {
                if let Err(e) = d.handle_timeout(now) {
                    akio_log::debug!(target: "akio_webrtc", "dtls: {e}");
                    failed[i] = true;
                }
            }
        }
        // A handshake latched onto tentatively fails without harm (ADR-082).
        if (failed[0] && !self.latch_dtls_failed(1)) || (failed[1] && !self.latch_dtls_failed(2)) {
            self.alive = false;
        }
        if let Some(s) = self.sctp.as_mut() {
            if s.poll_timeout().is_some_and(|t| t <= now) {
                s.handle_timeout(now);
            }
        }
        self.media_timers(now);
        if self.cfg.jitter.is_some() {
            self.jitter_release(now);
        }
        if self.cfg.video_playout.is_some() {
            self.video_release(now);
        }
        self.cc_flush(now);
        self.pace(now);
        self.send_probes(now);
        self.pump(now);
    }

    fn die(&mut self) {
        self.alive = false;
    }

    /// Sends DTLS close_notify; the peer is dead afterwards.
    pub(crate) fn close(&mut self, now: Instant) {
        if self.tp_entry() {
            self.tp_each(|s| s.tp_close(now));
        }
        if let Some(s) = self.sctp.as_mut() {
            s.abort();
        }
        self.flush_sctp(now);
        if let Some(d) = self.dtls.as_mut() {
            d.close();
        }
        self.flush_dtls(now);
        if let Some(d) = self.rtcp.dtls.as_mut() {
            d.close();
        }
        self.flush_rtcp_dtls(now);
        self.ice.close();
        self.alive = false;
    }

    fn handle_dtls(&mut self, now: Instant, data: Option<&[u8]>) {
        if self.dtls.is_none() {
            self.start_dtls(now);
        }
        let Some(d) = self.dtls.as_mut() else { return };
        if let Some(data) = data {
            if let Err(e) = d.handle_datagram(now, data) {
                akio_log::debug!(target: "akio_webrtc", "dtls: {e}");
                // A handshake latched onto tentatively fails without harm (ADR-082).
                if !self.latch_dtls_failed(1) {
                    self.die();
                }
            }
        }
    }

    fn start_dtls(&mut self, now: Instant) {
        if self.dtls.is_some() {
            return;
        }
        let peer = self.remote_addr;
        self.dtls = self.new_dtls(now, peer);
    }

    /// A DTLS association in the negotiated role (`peer`: a server's client address, for its
    /// cookies); `None` before the role and fingerprint are known, or when it cannot be made
    /// (the peer is then dead).
    fn new_dtls(&mut self, now: Instant, peer: Option<SocketAddr>) -> Option<Connection> {
        let (Some(role), Some(fp)) = (self.dtls_role, self.remote_fp.clone()) else {
            return None;
        };
        let mut cfg =
            DtlsConfig::webrtc(self.identity.clone(), PeerVerifier::Fingerprints(vec![fp]));
        if self.cfg.dtls13 {
            // A DTLS 1.3 ClientHello DTLS 1.2 servers answer; a server takes either.
            cfg = cfg.with_versions(vec![DtlsVersion::Dtls13, DtlsVersion::Dtls12]);
        }
        if self.cfg.dtls_mki > 0 {
            // RFC 5764 §4.1.3 (ADR-082): the MKI's value counts the session's handshakes.
            self.dtls_mki_gen = self.dtls_mki_gen.wrapping_add(1);
            let n = usize::from(self.cfg.dtls_mki);
            let count = self.dtls_mki_gen.to_be_bytes();
            let mut mki = vec![0u8; n];
            for (d, g) in mki.iter_mut().rev().zip(count.iter().rev()) {
                *d = *g;
            }
            cfg = cfg.with_srtp_mki(mki).with_srtp_accept_mki(true);
        }
        let cfg = Arc::new(cfg);
        let r = match role {
            Role::Client => Connection::client(cfg, now),
            Role::Server => {
                let peer = peer.map(|a| a.to_string()).unwrap_or_default();
                Connection::server(cfg, now, peer.as_bytes())
            }
        };
        match r {
            Ok(c) => Some(c),
            Err(e) => {
                akio_log::debug!(target: "akio_webrtc", "dtls: {e}");
                self.die();
                None
            }
        }
    }

    /// The negotiated header protection on the SRTP contexts: cryptex on what is sent once
    /// negotiated (received cryptex is decrypted whenever this side offers or accepts it, so
    /// packets sent right after the remote's answer are not lost), RFC 6904 ids both ways.
    fn apply_srtp_options(&mut self) {
        let (cryptex, rx_cryptex) = (self.cryptex, self.cfg.cryptex);
        // Setting the ids derives the session keys again: only when they change.
        let ids = (self.enc_ids != self.srtp_enc_ids).then(|| self.enc_ids.clone());
        let apply = |c: Srtp, cx: bool| {
            let c = c.with_cryptex(cx);
            match &ids {
                Some(ids) => c.with_encrypted_header_extensions(ids),
                None => c,
            }
        };
        self.srtp_tx = self.srtp_tx.take().map(|c| apply(c, cryptex));
        self.srtp_rx = self.srtp_rx.take().map(|c| apply(c, rx_cryptex));
        if self.srtp_tx.is_some() || self.srtp_rx.is_some() {
            self.srtp_enc_ids.clone_from(&self.enc_ids);
        }
    }

    fn handle_rtp(&mut self, now: Instant, data: &[u8]) {
        let Some(rx) = self.srtp_rx.as_mut() else {
            return;
        };
        let Ok(pkt) = rx.unprotect_rtp(data) else {
            return;
        };
        if self.latch_rx.is_some() {
            self.latch_auth(now, 1);
        }
        if is_cryptex(data) {
            self.stats.cryptex_received += 1;
        }
        let Some(h) = RtpHeader::parse(&pkt, self.rx_ext()) else {
            return;
        };
        let ecn = std::mem::take(&mut self.rx_ecn);
        if ecn != 0 {
            self.stats.ecn_ect_received += 1;
            if ecn == 3 {
                self.stats.ecn_ce_received += 1;
            }
        }
        if self.ecn6679.rx {
            self.ecn6679
                .receiver
                .on_received(h.ssrc, h.sequence_number, ecn);
        }
        if self.ccfb {
            // RFC 8888 reports the ECN codepoint each packet arrived with.
            self.ccfb_rx
                .on_received(h.ssrc, h.sequence_number, now, ecn);
        } else if let Some(seq) = h.ext.transport_cc {
            self.cc_received(now, seq, h.ssrc);
        }
        let Some(route) = self.route(&h) else {
            return;
        };
        let fp = self.media[route.line].fec_pts;
        if fp.flexfec == Some(h.payload_type) {
            // A FlexFEC packet: the protected SSRC is in its header (flexfec-03).
            self.stats.fec_received += 1;
            let payload = h.payload(&pkt);
            let Some(protected) =
                akio_rtp::fec::FecHeader::parse(FecScheme::Flexfec03, payload).and_then(|f| f.ssrc)
            else {
                return;
            };
            let rec = match self.fec_decoder(route.line, protected) {
                Some(d) => d.on_fec(payload),
                None => return,
            };
            self.deliver_recovered(now, route.line, rec);
            return;
        }
        if route.repairs.is_none() && fp.red.is_some() && fp.red == Some(h.payload_type) {
            let Some(inner) = akio_rtp::fec::red::unwrap_primary(&pkt) else {
                return;
            };
            let Some(ih) = RtpHeader::parse(&inner, self.rx_ext()) else {
                return;
            };
            if fp.ulpfec == Some(ih.payload_type) {
                // ULPFEC in RED: it takes a sequence number of the media stream.
                self.stats.fec_received += 1;
                self.fec_seq(now, route.line, h.ssrc, h.sequence_number, h.timestamp);
                let rec = match self.fec_decoder(route.line, h.ssrc) {
                    Some(d) => d.on_fec(ih.payload(&inner)),
                    None => return,
                };
                self.deliver_recovered(now, route.line, rec);
                return;
            }
            self.media_packet(now, route, &inner, &ih);
            return;
        }
        let line = &self.media[route.line];
        let audio_red = line.red == Some(h.payload_type)
            || line.red_other.iter().any(|r| r.0 == h.payload_type);
        if route.repairs.is_none() && audio_red {
            self.opus_red(now, route.line, &pkt, &h);
            return;
        }
        self.media_packet(now, route, &pkt, &h);
    }

    /// An Opus RED packet (RFC 2198): each redundant block stands in for a packet lost
    /// before it, then the primary block is the packet itself. As libwebrtc sends it, the
    /// redundant blocks are the packets right before (the last one sequence number - 1 ...);
    /// copies of packets already received are dropped by the receive stream.
    fn opus_red(&mut self, now: Instant, line: usize, pkt: &[u8], h: &RtpHeader) {
        let Some(blocks) = akio_rtp::fec::red::parse(h.payload(pkt)) else {
            return;
        };
        let Some((primary, redundant)) = blocks.split_last() else {
            return;
        };
        let l = &self.media[line];
        if l.codec(primary.pt).is_none() {
            return;
        }
        let n = redundant.len();
        let mut last_off = u16::MAX;
        for (i, b) in redundant.iter().enumerate() {
            // Older blocks first, each with a larger offset; anything else is not RED as sent.
            if b.pt != primary.pt || b.timestamp_offset == 0 || b.timestamp_offset >= last_off {
                last_off = 0;
                continue;
            }
            last_off = b.timestamp_offset;
            let d = (n - i) as u16;
            let p = Pkt {
                ssrc: h.ssrc,
                seq: h.sequence_number.wrapping_sub(d),
                pt: b.pt,
                ts: h.timestamp.wrapping_sub(u32::from(b.timestamp_offset)),
                marker: false,
                rid: None,
                rtx: false,
                ext: None,
            };
            if self.recv.contains_key(&h.ssrc) && self.deliver(now, line, &p, b.data, true) {
                self.stats.red_recovered += 1;
            }
        }
        let p = Pkt {
            ssrc: h.ssrc,
            seq: h.sequence_number,
            pt: primary.pt,
            ts: h.timestamp,
            marker: h.marker,
            rid: h.ext.rid.as_deref(),
            rtx: false,
            ext: Some(&h.ext),
        };
        self.deliver(now, line, &p, primary.data, false);
    }

    /// The FEC decoder of the received media stream `ssrc` on line `line`, made when FEC
    /// receiving is negotiated there.
    fn fec_decoder(&mut self, line: usize, ssrc: u32) -> Option<&mut FecDecoder> {
        let scheme = self.media.get(line)?.fec_pts.receive_scheme()?;
        if !self.fec_rx.contains_key(&ssrc) && self.fec_rx.len() >= MAX_FEC_DECODERS {
            return None;
        }
        Some(
            self.fec_rx
                .entry(ssrc)
                .or_insert_with(|| FecDecoder::new(scheme, ssrc)),
        )
    }

    /// A media packet (`pkt`, RED removed) or an RTX packet of a media stream.
    fn media_packet(&mut self, now: Instant, route: Route, pkt: &[u8], h: &RtpHeader) {
        let mut payload = h.payload(pkt);
        let (ssrc, seq, pt) = match route.repairs {
            Some(main) => {
                let line = &self.media[route.line];
                let fp = line.fec_pts;
                let Some(orig) = line
                    .rtx_of(h.payload_type)
                    .map(|c| c.pt)
                    .or_else(|| fp.red.filter(|_| fp.red_rtx == Some(h.payload_type)))
                else {
                    return;
                };
                if payload.len() < 2 {
                    return; // padding-only probe
                }
                let osn = u16::from_be_bytes([payload[0], payload[1]]);
                payload = &payload[2..];
                if fp.red == Some(orig) {
                    // A retransmitted RED packet: its primary block.
                    let Some(b) =
                        akio_rtp::fec::red::parse(payload).and_then(|b| b.last().copied())
                    else {
                        return;
                    };
                    if fp.ulpfec == Some(b.pt) {
                        self.fec_seq(now, route.line, main, osn, h.timestamp);
                        return;
                    }
                    payload = b.data;
                    (main, osn, b.pt)
                } else {
                    (main, osn, orig)
                }
            }
            None => {
                let (rec, partial) = if self.media[route.line].fec_pts.receive_scheme().is_some() {
                    match self.fec_decoder(route.line, h.ssrc) {
                        // Packets rebuilt only in part go to the depacketizer once a later
                        // frame starts (their group's FEC has come by then).
                        Some(d) => (d.on_media(pkt), d.take_partials(h.timestamp)),
                        None => (Vec::new(), Vec::new()),
                    }
                } else {
                    (Vec::new(), Vec::new())
                };
                for pp in partial {
                    self.deliver_partial(now, route.line, &pp.packet);
                }
                let p = Pkt {
                    ssrc: h.ssrc,
                    seq: h.sequence_number,
                    pt: h.payload_type,
                    ts: h.timestamp,
                    marker: h.marker,
                    rid: h.ext.rid.as_deref(),
                    rtx: false,
                    ext: Some(&h.ext),
                };
                self.deliver(now, route.line, &p, payload, false);
                self.deliver_recovered(now, route.line, rec);
                return;
            }
        };
        let p = Pkt {
            ssrc,
            seq,
            pt,
            ts: h.timestamp,
            marker: h.marker,
            rid: h.ext.rid.as_deref(),
            rtx: true,
            ext: Some(&h.ext),
        };
        self.deliver(now, route.line, &p, payload, false);
    }

    /// Media packets rebuilt by FEC.
    fn deliver_recovered(&mut self, now: Instant, line: usize, rec: Vec<Vec<u8>>) {
        for r in rec {
            let Some(h) = RtpHeader::parse(&r, self.rx_ext()) else {
                continue;
            };
            self.stats.fec_recovered += 1;
            let p = Pkt {
                ssrc: h.ssrc,
                seq: h.sequence_number,
                pt: h.payload_type,
                ts: h.timestamp,
                marker: h.marker,
                rid: h.ext.rid.as_deref(),
                rtx: false,
                ext: Some(&h.ext),
            };
            self.deliver(now, line, &p, h.payload(&r), true);
        }
    }

    /// A media packet FEC rebuilt only in part (`packet`: its header and the start of the rest):
    /// its frame goes out marked partial (not contiguous) instead of being given up. Not in RTP
    /// mode, where packets are handed out whole or not at all.
    fn deliver_partial(&mut self, now: Instant, line: usize, packet: &[u8]) {
        if self.cfg.rtp_mode {
            return;
        }
        let Some(h) = RtpHeader::parse(packet, self.rx_ext()) else {
            return; // its header extensions were not rebuilt
        };
        let payload = h.payload(packet);
        let Some(codec) = self.media[line].codec(h.payload_type).cloned() else {
            return;
        };
        if payload.is_empty() || codec.codec.kind() != MediaKind::Video {
            return;
        }
        let Some(recv) = self.recv.get_mut(&h.ssrc) else {
            return;
        };
        let Some(ext_seq) = recv.stream.receive_recovered(now, h.sequence_number) else {
            return;
        };
        let Some((pt, asm)) = recv.assembler.as_mut() else {
            return;
        };
        if *pt != h.payload_type {
            return;
        }
        self.stats.fec_partial += 1;
        asm.push_partial(ext_seq, h.timestamp, h.marker, payload, now);
        self.pop_frames(now, line, h.ssrc, false);
    }

    /// A ULPFEC packet took sequence number `seq` of the media stream `ssrc`: it is not
    /// missing.
    fn fec_seq(&mut self, now: Instant, line: usize, ssrc: u32, seq: u16, ts: u32) {
        if let Some(r) = recv_entry(&mut self.recv, &self.media, line, ssrc, 90_000) {
            let e = r.stream.receive(now, seq, ts);
            if let (Some(e), Some(j)) = (e, r.jitter.as_mut()) {
                j.buf.skip(e);
                return;
            }
            if let (Some(e), Some((_, a))) = (e, r.assembler.as_mut()) {
                a.skip(e);
                // The number may have been the last thing the frames after it waited for
                // (a repaired FEC packet arriving after them): emit them now, not with the
                // next media packet, which may never come.
                self.pop_frames(now, line, ssrc, false);
            }
        }
    }

    /// Emits the frames the assembler of the received stream `ssrc` (on `line`) has complete
    /// (`rtx`: the packet that completed them was a retransmission), or with the video
    /// playout buffer (ADR-092) puts them into it and emits those due.
    fn pop_frames(&mut self, now: Instant, line: usize, ssrc: u32, rtx: bool) {
        if self.cfg.video_playout.is_some() && !self.cfg.rtp_mode {
            self.video_push(now, line, ssrc, rtx);
            return;
        }
        let Some(l) = self.media.get(line) else {
            return;
        };
        let mid = l.mid;
        let Some(recv) = self.recv.get_mut(&ssrc) else {
            return;
        };
        let rid = recv.rid.clone();
        let krtt = Self::keyframe_rtt(recv, l);
        let video = l.kind == MediaKind::Video;
        let Recv {
            assembler,
            keyframe,
            ..
        } = recv;
        let Some((pt, asm)) = assembler.as_mut() else {
            return;
        };
        let Some(codec) = l.codec(*pt) else {
            return;
        };
        let mut ask = false;
        while let Some(f) = asm.pop() {
            // After a given-up packet, video frames up to a keyframe cannot be decoded.
            if video {
                ask |= keyframe.on_frame(now, f.keyframe, f.contiguous && !f.partial, krtt);
            }
            self.events.push_back(RtcEvent::MediaData(MediaData {
                mid,
                pt: Pt::from(*pt),
                rid: rid.clone(),
                codec: Some(codec.codec),
                time: MediaTime::new(
                    f.timestamp,
                    Frequency::new(codec.clock).unwrap_or(Frequency::NINETY_KHZ),
                ),
                network_time: f.first_arrival,
                // A frame with a packet rebuilt in part may be corrupt.
                contiguous: f.contiguous && !f.partial,
                playout_time: None,
                data: Arc::from(f.data),
            }));
        }
        if ask {
            self.request_keyframe_on_loss(line, ssrc);
        }
    }

    /// One media packet into its receive stream and on to the application; whether it was
    /// new there (not a duplicate).
    fn deliver(
        &mut self,
        now: Instant,
        line_idx: usize,
        p: &Pkt<'_>,
        payload: &[u8],
        recovered: bool,
    ) -> bool {
        let l = &self.media[line_idx];
        if l.stopped || !l.dir.receives() {
            return false;
        }
        if payload.is_empty() {
            // Padding only: not a gap in the media stream.
            if !recovered && self.recv.contains_key(&p.ssrc) {
                self.fec_seq(now, line_idx, p.ssrc, p.seq, p.ts);
            }
            return false;
        }
        let Some((codec_kind, codec_clock)) =
            self.media[line_idx].codec(p.pt).map(|c| (c.codec, c.clock))
        else {
            return false;
        };
        let audio = codec_kind.kind() == MediaKind::Audio;
        let reorder = if audio {
            self.cfg.reorder_audio
        } else {
            self.cfg.reorder_video
        };
        let rtp_mode = self.cfg.rtp_mode;
        let mid = self.media[line_idx].mid;
        let Some(recv) = recv_entry(&mut self.recv, &self.media, line_idx, p.ssrc, codec_clock)
        else {
            return false;
        };
        if recv.rid.is_none() {
            recv.rid = p.rid.map(str::to_owned);
        }
        let got = if recovered {
            recv.stream.receive_recovered(now, p.seq)
        } else {
            recv.stream.receive(now, p.seq, p.ts)
        };
        let Some(ext_seq) = got else {
            return false;
        };
        if audio && payload.len() > 2 {
            recv.audio_rate.0 += payload.len() as u64;
            recv.audio_rate.1 += 1;
            recv.audio_ptime.on_packet(ext_seq, p.ts);
        }
        let (ssrc, pt) = (p.ssrc, p.pt);
        if rtp_mode {
            self.events.push_back(RtcEvent::Rtp(RtpPacket {
                seq_no: ext_seq,
                ssrc,
                pt: Pt::from(pt),
                marker: p.marker,
                rtp_time: p.ts,
                time: MediaTime::new(
                    u64::from(p.ts),
                    Frequency::new(codec_clock).unwrap_or(Frequency::NINETY_KHZ),
                ),
                received: now,
                payload: Arc::from(payload),
                mid,
                rid: recv.rid.clone(),
                codec: Some(codec_kind),
                extensions: p.ext.map(forward::forwarded_ext).unwrap_or_default(),
            }));
            return true;
        }
        if let (true, Some(bounds)) = (audio, self.cfg.jitter) {
            let pushed = self.jitter_push(
                now,
                line_idx,
                ssrc,
                ext_seq,
                p,
                payload,
                codec_clock,
                bounds,
            );
            if let Some(r) = self.recv.get_mut(&ssrc) {
                // Buffered: it plays (a late or duplicate one is discarded and reported so).
                receipts::late_arrival(r, ext_seq, pushed == Some(akio_rtp::JitterPush::Buffered));
            }
            return true;
        }
        // With the video playout buffer a missing packet is given up at the playout deadline
        // of the frame behind it (ADR-092 update); the count is then only a bound.
        let reorder = if !audio && self.cfg.video_playout.is_some() {
            reorder.max(playout::VIDEO_HOLE_PACKETS)
        } else {
            reorder
        };
        if recv.assembler.as_ref().is_none_or(|(x, _)| *x != pt) {
            recv.assembler = Some((pt, FrameAssembler::new(codec_kind.rtp(), reorder)));
        }
        if audio {
            let played = recv
                .assembler
                .as_ref()
                .is_some_and(|(_, a)| a.accepts(ext_seq));
            receipts::late_arrival(recv, ext_seq, played);
        }
        let Some((_, asm)) = recv.assembler.as_mut() else {
            return false;
        };
        asm.push(ext_seq, p.ts, p.marker, payload, now);
        self.pop_frames(now, line_idx, ssrc, p.rtx);
        true
    }

    /// Which line (and repaired stream) an incoming packet belongs to.
    fn route(&mut self, h: &RtpHeader) -> Option<Route> {
        if let Some(r) = self.routes.get(&h.ssrc) {
            let l = &self.media[r.line];
            if l.stopped || !l.dir.receives() {
                return None;
            }
            return Some(*r);
        }
        let mut found = None;
        for (i, l) in self.media.iter().enumerate() {
            if l.remote_ssrcs.contains(&h.ssrc) {
                found = Some(Route {
                    line: i,
                    repairs: l.remote_rtx.get(&h.ssrc).copied(),
                });
                break;
            }
        }
        if found.is_none() {
            let line = h
                .ext
                .mid
                .as_deref()
                .and_then(|m| self.media.iter().position(|l| l.mid.as_str() == m))
                .or_else(|| {
                    let c: Vec<usize> = self
                        .media
                        .iter()
                        .enumerate()
                        .filter(|(_, l)| !l.stopped && l.knows_pt(h.payload_type))
                        .map(|(i, _)| i)
                        .collect();
                    (c.len() == 1).then(|| c[0])
                })?;
            let l = &self.media[line];
            let repairs = if l.is_rtx(h.payload_type) {
                // Unsignalled RTX: repairs the stream of its repaired RID (simulcast), else the
                // line's (first) media stream.
                let by_rid = h.ext.rrid.as_deref().and_then(|rr| {
                    self.recv
                        .iter()
                        .find(|(s, r)| {
                            r.line == line
                                && r.rid.as_deref() == Some(rr)
                                && self.routes.get(s).is_some_and(|x| x.repairs.is_none())
                        })
                        .map(|(s, _)| *s)
                });
                let main = match by_rid {
                    Some(m) => m,
                    None => self
                        .routes
                        .iter()
                        .find(|(_, r)| r.line == line && r.repairs.is_none())
                        .map(|(s, _)| *s)?,
                };
                Some(main)
            } else {
                None
            };
            found = Some(Route { line, repairs });
        }
        let r = found?;
        let l = &self.media[r.line];
        if l.stopped || !l.dir.receives() {
            return None;
        }
        if self.routes.len() < 256 {
            self.routes.insert(h.ssrc, r);
        }
        Some(r)
    }

    /// A received SRTCP packet; `rtcp_comp`: it came on component 2 (no rtcp-mux), where
    /// DTLS-SRTP has keys of its own.
    fn handle_rtcp(&mut self, now: Instant, data: &[u8], rtcp_comp: bool) {
        let rx = if rtcp_comp && !self.sdes.active {
            self.rtcp.srtcp_rx.as_mut()
        } else {
            self.srtp_rx.as_mut()
        };
        let Some(rx) = rx else {
            return;
        };
        let Ok(pkt) = rx.unprotect_rtcp(data) else {
            return;
        };
        if self.latch_rx.is_some() {
            self.latch_auth(now, if rtcp_comp { 2 } else { 1 });
        }
        let Ok(pkts) = akio_rtp::parse_compound(&pkt) else {
            return;
        };
        let ntp = self.ntp(now);
        if self.ecn6679.tx {
            self.ecn6679_input(now, &pkts);
        }
        for p in pkts {
            match p {
                Rtcp::SenderReport {
                    ssrc,
                    info,
                    reports,
                } => {
                    if let Some(r) = self.recv.get_mut(&ssrc) {
                        r.stream.handle_sender_report(now, &info);
                        let mid = self.media[r.line].mid;
                        self.events.push_back(RtcEvent::Other(Other::SenderReport {
                            mid,
                            ssrc,
                            ntp_time: info.ntp_time,
                            rtp_time: info.rtp_time,
                        }));
                    }
                    self.report_blocks(now, ntp, &reports);
                }
                Rtcp::ReceiverReport { reports, .. } => self.report_blocks(now, ntp, &reports),
                Rtcp::Nack {
                    media_ssrc, lost, ..
                } => self.resend(now, media_ssrc, &lost),
                Rtcp::Pli { media_ssrc, .. } => {
                    self.keyframe_request(media_ssrc, KeyframeRequestKind::Pli);
                }
                Rtcp::Fir { entries, .. } => {
                    for (s, _) in entries {
                        self.keyframe_request(s, KeyframeRequestKind::Fir);
                    }
                }
                Rtcp::TransportCc(fb) => self.cc_twcc(now, &fb),
                Rtcp::CongestionControl(fb) => self.cc_ccfb(now, &fb),
                Rtcp::Remb { bitrate, ssrcs, .. } => {
                    self.remb = (bitrate > 0).then_some(bitrate);
                    self.apply_remote_caps();
                    self.events
                        .push_back(RtcEvent::Other(Other::RemoteBitrateEstimate {
                            bitrate,
                            ssrcs,
                        }));
                }
                Rtcp::Tmmbr {
                    sender_ssrc,
                    entries,
                } => self.handle_tmmbr(now, sender_ssrc, &entries),
                Rtcp::Tmmbn {
                    sender_ssrc,
                    entries,
                } => {
                    self.events
                        .push_back(RtcEvent::Other(Other::MaxBitrateNotification {
                            ssrc: sender_ssrc,
                            entries: entries.iter().map(|e| (e.ssrc, e.bitrate)).collect(),
                        }));
                }
                Rtcp::ExtendedReport { ssrc, blocks } => {
                    self.handle_xr(now, ntp, ssrc, &blocks);
                    self.handle_receipts(ssrc, &blocks);
                }
                Rtcp::SourceDescription(chunks) => self.handle_sdes(&chunks),
                _ => {}
            }
        }
    }

    fn bwe_event(&mut self) {
        if let Some(b) = &self.bwe {
            let e = b.estimate();
            // Report changes of more than 5 %.
            if self.last_estimate == 0 || e.abs_diff(self.last_estimate) * 20 > self.last_estimate {
                self.last_estimate = e;
                self.events
                    .push_back(RtcEvent::Other(Other::EgressBitrateEstimate(e)));
            }
        }
    }

    fn report_blocks(&mut self, now: Instant, ntp: u64, blocks: &[akio_rtp::ReportBlock]) {
        for b in blocks {
            let found = self
                .media
                .iter()
                .enumerate()
                .find_map(|(i, l)| l.send_of(b.ssrc).map(|e| (i, e)));
            if let Some((li, enc)) = found {
                let l = &mut self.media[li];
                l.send_mut(enc).handle_report_block(now, ntp, b);
                let (send, fec) = l.fec_of(enc);
                if send.packets_sent() > fec.prev.0 {
                    // The FEC protection follows the loss before repair: what the receiver
                    // reports, or (NACK repairs losses before the report) the share of packets
                    // it asked to have retransmitted since the previous report. Reports
                    // without anything sent since leave it alone. Each simulcast encoding has
                    // its own.
                    let (sent, resent) = (send.packets_sent(), send.packets_resent());
                    let (ps, pr) = fec.prev;
                    fec.prev = (sent, resent);
                    let nacked = (resent.saturating_sub(pr) as f64 / (sent - ps) as f64).min(1.0);
                    let loss = (f64::from(b.fraction_lost) / 256.0).max(nacked);
                    if let Some(pol) = fec.policy.as_mut() {
                        fec.evaluated = Some(now);
                        pol.on_loss(now, loss);
                        let prot = fec_protection(&self.cfg, pol, now);
                        if let Some(e) = fec.enc.as_mut() {
                            e.set_protection(prot);
                        }
                    }
                }
                if let Some(rtt) = l.rtt() {
                    for r in self.recv.values_mut() {
                        r.stream.set_rtt(rtt);
                    }
                    if let Some(b) = self.bwe.as_mut() {
                        b.set_rtt(rtt);
                    }
                }
            }
        }
    }

    fn keyframe_request(&mut self, media_ssrc: u32, kind: KeyframeRequestKind) {
        let found = self
            .media
            .iter()
            .find_map(|l| l.send_of(media_ssrc).map(|e| (l, e)));
        if let Some((l, enc)) = found {
            self.events.push_back(RtcEvent::Keyframe(KeyframeRequest {
                mid: l.mid,
                rid: enc.map(|i| l.sim[i].rid.clone()),
                kind,
            }));
        }
    }

    fn resend(&mut self, now: Instant, media_ssrc: u32, lost: &[u16]) {
        let Some((idx, enc)) = self
            .media
            .iter()
            .enumerate()
            .find_map(|(i, l)| l.send_of(media_ssrc).map(|e| (i, e)))
        else {
            return;
        };
        let line = &self.media[idx];
        if line.stopped || !(line.dir.sends() || !line.negotiated && line.want.sends()) {
            return;
        }
        if !self.xt.tps.is_empty() {
            // Retransmissions go out on their line's transport.
            let mid = line.mid;
            if let Some(k) = self.tp_redirect(mid) {
                return self.with_tp(k, |s| s.resend(now, media_ssrc, lost));
            }
        }
        let line = &mut self.media[idx];
        if self.srtp_tx.is_none() || self.ice.send_pair().is_none() {
            return;
        }
        let rtx_pt = match line.last_pt {
            Some(p) if line.fec_pts.red == Some(p) => line.fec_pts.red_rtx,
            p => p.and_then(|p| line.codec(p)).and_then(|c| c.rtx),
        };
        let twcc_id = line.ext.id_of(Extension::TransportCc);
        let ast_id = line.ext.id_of(Extension::AbsSendTime);
        let has_rrid = line.ext.id_of(Extension::RepairedRtpStreamId).is_some();
        let map = line.ext.clone();
        let uses_rtx = rtx_pt.is_some() && line.send_mut(enc).rtx_ssrc().is_some();
        let pkts = line
            .send_mut(enc)
            .resend_with(now, lost, rtx_pt, &map, |e| {
                // Send-time extensions are filled as the packet leaves.
                if twcc_id.is_some() {
                    e.transport_cc = Some(0);
                }
                if ast_id.is_some() {
                    e.abs_send_time = Some(0);
                }
                // An RTX stream names the encoding it repairs (RFC 8852).
                if rtx_pt.is_some() {
                    let rid = e.rid.take();
                    if has_rrid {
                        e.rrid = rid;
                    }
                }
            });
        for raw in pkts {
            let protected = if uses_rtx {
                None
            } else {
                // No RTX: resend the original protected datagram rather than protecting the
                // old index again with freshly patched extension values (nonce reuse).
                if raw.len() < 12 {
                    continue;
                }
                let seq = u16::from_be_bytes([raw[2], raw[3]]);
                let ssrc = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
                let Some((_, _, _, p)) = self
                    .protected
                    .iter()
                    .rev()
                    .find(|(_, s, q, _)| *s == ssrc && *q == seq)
                else {
                    continue;
                };
                Some(p.clone())
            };
            let q = pacing::Queued {
                raw,
                twcc: twcc_id,
                ast: ast_id,
                fec: false,
                at: now,
                tp: 0,
                protected,
            };
            self.send_rtp(now, pacing::Class::Retransmission, q);
        }
    }

    /// NACKs, RTCP reports, TWCC feedback, statistics.
    fn media_timers(&mut self, now: Instant) {
        if self.srtp_tx.is_none() && !self.tp_any_srtp() {
            return;
        }
        // NACKs.
        let mut out = Vec::new();
        for r in self.recv.values_mut() {
            if let Some(lost) = r.stream.poll_nack(now) {
                let sender = self.media.get(r.line).map_or(0, |l| l.send.ssrc());
                out.push(Rtcp::Nack {
                    sender_ssrc: sender,
                    media_ssrc: r.stream.ssrc(),
                    lost,
                });
            }
        }
        for p in out {
            self.send_rtcp(std::slice::from_ref(&p));
        }
        // Congestion control feedback: RFC 8888 when negotiated, else transport-wide.
        self.send_cc_feedback(now);
        // RFC 6679 ECN feedback, early on news (ADR-082).
        if self.ecn6679.rx && !self.ccfb && self.ecn6679.receiver.urgent() {
            self.send_ecn6679(now, false);
        }
        // Reports.
        if self.next_rtcp.is_none_or(|t| t <= now) {
            self.next_rtcp = Some(now + RTCP_INTERVAL);
            self.send_reports(now);
        }
        if let (Some(t), Some(d)) = (self.next_stats, self.cfg.stats_interval) {
            if t <= now {
                self.next_stats = Some(now + d);
                let rtt = self.media.iter().find_map(MediaLine::rtt);
                self.events.push_back(RtcEvent::Other(Other::PeerStats {
                    bytes_sent: self.stats.bytes_sent,
                    bytes_received: self.stats.bytes_received,
                    packets_sent: self.stats.packets_sent,
                    packets_received: self.stats.packets_received,
                    rtt_ms: rtt.map(|r| r.as_millis() as u64),
                    xr_rtt_ms: self.xr_rtt.map(|r| r.as_millis() as u64),
                    fec_sent: self.stats.fec_sent,
                    fec_received: self.stats.fec_received,
                    fec_recovered: self.stats.fec_recovered,
                    fec_partial: self.stats.fec_partial,
                    paced_dropped: self.pacer.dropped,
                    ecn_ect_received: self.stats.ecn_ect_received,
                    ecn_ce_received: self.stats.ecn_ce_received,
                    ecn_ce_reported: self.bwe.as_ref().map_or(0, |b| b.ecn_counts().1),
                    ccfb: self.ccfb,
                    dtls: self.dtls_version.map(|v| match v {
                        DtlsVersion::Dtls13 => "DTLS 1.3",
                        _ => "DTLS 1.2",
                    }),
                    cryptex_received: self.stats.cryptex_received,
                    red_recovered: self.stats.red_recovered,
                    keyframes_requested: self.stats.keyframes_requested,
                    xr_received: self.stats.xr_received,
                    xr_lost: self.stats.xr_lost,
                    xr_duplicated: self.stats.xr_duplicated,
                    rtcp_mux: self.ice.components() == 1,
                    ecn_marked_sent: self.ecn.marked_sent + self.xt_sum(|t| t.ecn.marked_sent),
                    ecn_failures: self.ecn.failures + self.xt_sum(|t| t.ecn.failures),
                    ecn_state: match self.ecn.phase {
                        ecn::Phase::Off => "off",
                        ecn::Phase::Testing => "testing",
                        ecn::Phase::Capable => "capable",
                        ecn::Phase::Verifying => "verifying",
                        ecn::Phase::Failed => "failed",
                    },
                    latched: self.latch_moves(),
                    twcc_spaces: self.xt.split.then_some(match self.xt.cc.spaces {
                        cc::Spaces::Unknown => "unknown",
                        cc::Spaces::Shared => "shared",
                        cc::Spaces::PerTransport => "per-transport",
                    }),
                }));
            }
        }
    }

    fn send_reports(&mut self, now: Instant) {
        let ntp = self.ntp(now);
        let mut compounds = Vec::new();
        for (i, l) in self.media.iter().enumerate() {
            if l.stopped || !l.negotiated {
                continue;
            }
            let mut blocks = Vec::new();
            for r in self.recv.values_mut().filter(|r| r.line == i) {
                if let Some(b) = r.stream.report_block(now) {
                    blocks.push(b);
                }
            }
            blocks.truncate(31);
            let receiving = !blocks.is_empty();
            let ssrc = l.send.ssrc();
            let mut pkts = Vec::new();
            match l.send.sender_report(now, ntp) {
                Some(info) => pkts.push(Rtcp::SenderReport {
                    ssrc,
                    info,
                    reports: blocks,
                }),
                None if !blocks.is_empty() => pkts.push(Rtcp::ReceiverReport {
                    ssrc,
                    reports: blocks,
                }),
                None if l.sim.is_empty() => continue,
                None => {}
            }
            let mut sdes = vec![(ssrc, vec![(1, self.cname.clone())])];
            // One SR per simulcast encoding that sent something.
            for e in &l.sim {
                if let Some(info) = e.send.sender_report(now, ntp) {
                    let s = e.send.ssrc();
                    pkts.push(Rtcp::SenderReport {
                        ssrc: s,
                        info,
                        reports: Vec::new(),
                    });
                    sdes.push((s, vec![(1, self.cname.clone())]));
                }
            }
            if pkts.is_empty() {
                continue;
            }
            pkts.push(Rtcp::SourceDescription(sdes));
            if l.xr && receiving {
                // RFC 3611 §4.4: lets the sender's DLRR give this receiver the RTT.
                pkts.push(Rtcp::ExtendedReport {
                    ssrc,
                    blocks: vec![akio_rtp::XrBlock::ReceiverReferenceTime { ntp }],
                });
            }
            if let Some(b) = l.tmmbr_req {
                if let Some(t) = feedback::tmmbr_request(l, i, &self.recv, &self.routes, b) {
                    pkts.push(t);
                }
            }
            if let Some(xr) = self.ecn6679_summary(i, ssrc) {
                pkts.push(xr);
            }
            compounds.push(pkts);
        }
        if let Some(dlrr) = self.rrtr.dlrr(now) {
            let ssrc = self.media.first().map_or(1, |l| l.send.ssrc());
            let xr = Rtcp::ExtendedReport {
                ssrc,
                blocks: vec![dlrr],
            };
            match compounds.first_mut() {
                Some(c) => c.push(xr),
                None => compounds.push(vec![
                    Rtcp::ReceiverReport {
                        ssrc,
                        reports: Vec::new(),
                    },
                    xr,
                ]),
            }
        }
        self.add_remb(&mut compounds);
        compounds.extend(self.receipt_reports());
        for c in compounds {
            self.send_rtcp(&c);
        }
        if self.ecn6679.rx && !self.ccfb {
            self.send_ecn6679(now, true);
        }
        self.refresh_tmmbr(now);
    }

    // ---- output ----

    /// Moves what the sub-protocols produced into the output queues.
    fn pump(&mut self, now: Instant) {
        for _ in 0..8 {
            let mut progress = false;
            while let Some((t, ecn)) = self.ice.poll_transmit_ecn() {
                // RFC 6679 §7.2.2's ECN checks go out marked (ADR-086); nothing else does.
                self.transmits
                    .push_back((t.source, t.destination, t.contents, ecn));
            }
            while let Some(e) = self.ice.poll_event() {
                progress = true;
                match e {
                    IceEvent::StateChanged(s) => {
                        let s = self.tp_ice_state(IceConnectionState::from_ice(s));
                        if s != self.ice_state {
                            self.ice_state = s;
                            self.consent_state(now, s);
                            self.events.push_back(RtcEvent::IceState(s));
                        }
                    }
                    IceEvent::SelectedPair { local, remote } => {
                        self.on_selected_pair(now, local, remote);
                        self.events
                            .push_back(RtcEvent::Other(Other::IcePair { local, remote }));
                    }
                    IceEvent::EcnChecked { local, remote, ecn } => {
                        akio_log::debug!(target: "akio_webrtc", "ECN check {local} -> {remote}: the remote saw {ecn:?}");
                        self.ecn.on_ice_check((local, remote), ecn);
                    }
                    _ => {}
                }
            }
            if self.sdes.active && self.check_connected(now) {
                progress = true;
            }
            if self.dtls.is_none()
                && self.dtls_role == Some(Role::Client)
                && self.ice.send_pair().is_some()
            {
                self.start_dtls(now);
                progress = true;
            }
            if self.rtcp.dtls.is_none()
                && !self.sdes.active
                && self.ice.components() == 2
                && self.dtls_role == Some(Role::Client)
                && self.ice.send_pair_of(2).is_some()
            {
                // RFC 5764 §4.1: a DTLS-SRTP handshake of its own on the RTCP component.
                let peer = self.ice.send_pair_of(2).map(|p| p.1);
                self.rtcp.dtls = self.new_dtls(now, peer);
                progress = true;
            }
            if self.flush_dtls(now) {
                progress = true;
            }
            if self.flush_rtcp_dtls(now) {
                progress = true;
            }
            if self.flush_sctp(now) {
                progress = true;
            }
            if !progress {
                break;
            }
        }
        if !self.alive && !self.closed_emitted {
            self.closed_emitted = true;
            self.events.push_back(RtcEvent::Closed);
        }
    }

    /// DTLS datagrams out, DTLS events in. Whether anything happened.
    fn flush_dtls(&mut self, now: Instant) -> bool {
        let Some(d) = self.dtls.as_mut() else {
            return false;
        };
        let mut progress = false;
        let path = self
            .ice
            .send_pair()
            .or_else(|| self.remote_local.zip(self.remote_addr));
        while let Some(t) = d.poll_transmit() {
            if let Some((src, dest)) = path {
                self.transmits.push_back((src, dest, t, 0));
            }
        }
        let mut evs = Vec::new();
        while let Some(e) = d.poll_event() {
            evs.push(e);
        }
        for e in evs {
            progress = true;
            match e {
                DtlsEvent::Connected(info) => {
                    let role = self.dtls_role.unwrap_or(Role::Client);
                    // SDES media keeps its SDP keys: DTLS only carries data channels then.
                    let keys = info.srtp_keys.filter(|_| !self.sdes.active);
                    if let Some(keys) = keys {
                        if let Some(p) = Profile::from_id(keys.profile.id()) {
                            let (lk, ls) = keys.local(role);
                            let (rk, rs) = keys.remote(role);
                            let mki = info.srtp_mki.as_deref();
                            self.srtp_tx = dtls_srtp(p, mki, lk, ls);
                            self.srtp_rx =
                                dtls_srtp(p, mki, rk, rs).map(|c| c.with_replay_window(512));
                            self.srtp_enc_ids.clear();
                            self.apply_srtp_options();
                        }
                    }
                    if !self.latch_dtls_done(now, 1) {
                        // The description moved during a tentative latch: drop this
                        // association and let a fresh one start at the current pair.
                        self.dtls = None;
                        self.remote_addr = None;
                        self.remote_local = None;
                        self.dtls_up = false;
                        self.srtp_tx = None;
                        self.srtp_rx = None;
                        continue;
                    }
                    self.dtls_version = Some(info.version);
                    akio_log::debug!(target: "akio_webrtc", "dtls: connected with {}", info.version);
                    self.dtls_up = true;
                    self.check_connected(now);
                }
                DtlsEvent::ApplicationData(data) => {
                    if let Some(s) = self.sctp.as_mut() {
                        s.handle_packet(now, &data);
                    } else if self.app_negotiated {
                        // The peer's SCTP INIT can beat our Connected processing.
                        self.start_sctp(now);
                        if let Some(s) = self.sctp.as_mut() {
                            s.handle_packet(now, &data);
                        }
                    }
                }
                DtlsEvent::Closed => {
                    if !self.latch_dtls_failed(1) {
                        if self.dtls_up {
                            self.die();
                        } else {
                            // Ignore an unauthenticated close before the handshake completed.
                            self.dtls = None;
                            self.remote_addr = None;
                            self.remote_local = None;
                        }
                    }
                    break;
                }
                _ => {}
            }
        }
        progress
    }

    /// SCTP packets into DTLS records, SCTP events out.
    fn flush_sctp(&mut self, now: Instant) -> bool {
        if self.sctp.is_some() {
            if let Some(k) = self.tp_redirect_app() {
                return self.with_tp(k, |s| s.flush_sctp(now));
            }
        }
        let Some(s) = self.sctp.as_mut() else {
            return false;
        };
        let mut progress = false;
        while let Some(p) = s.poll_transmit(now) {
            progress = true;
            if let Some(d) = self.dtls.as_mut() {
                let _ = d.send_application_data(&p);
            }
        }
        while let Some(e) = s.poll_event() {
            progress = true;
            match e {
                SctpEvent::ChannelOpen { stream, label, .. } => {
                    if let Some(id) = self.by_stream.get(&stream).copied() {
                        self.events.push_back(RtcEvent::ChannelOpen(id, label));
                        continue;
                    }
                    let info = s.channel(stream);
                    let protocol_len = info.as_ref().map_or(0, |i| i.protocol.len());
                    if self.channels.len() >= MAX_CHANNELS
                        || label.len() > MAX_CHANNEL_LABEL
                        || protocol_len > MAX_CHANNEL_LABEL
                    {
                        akio_log::debug!(target: "akio_webrtc", "data channel {stream} refused: cap or label too long");
                        s.close_channel(now, stream);
                        continue;
                    }
                    let id = ChannelId(self.next_channel);
                    self.next_channel += 1;
                    self.by_stream.insert(stream, id);
                    let mut cfg = ChannelConfig::new(label.clone());
                    if let Some(i) = info {
                        cfg.ordered = i.ordered;
                        cfg.protocol = i.protocol;
                        cfg.priority = ChannelPriority::from_dcep_value(i.priority);
                    }
                    self.channels.insert(
                        id,
                        Channel {
                            cfg,
                            stream: Some(stream),
                        },
                    );
                    self.events.push_back(RtcEvent::ChannelOpen(id, label));
                }
                SctpEvent::ChannelData {
                    stream,
                    data,
                    binary,
                } => {
                    if let Some(id) = self.by_stream.get(&stream) {
                        self.events
                            .push_back(RtcEvent::ChannelData(*id, data, binary));
                    }
                }
                SctpEvent::ChannelClose { stream } => {
                    if let Some(id) = self.by_stream.remove(&stream) {
                        self.channels.remove(&id);
                        self.events.push_back(RtcEvent::ChannelClose(id));
                    }
                }
                SctpEvent::BufferedAmountLow { stream } => {
                    if let Some(id) = self.by_stream.get(&stream) {
                        self.events.push_back(RtcEvent::BufferedLow(*id));
                    }
                }
                _ => {}
            }
        }
        progress
    }

    /// The next output: datagrams first, then events, then the next deadline.
    pub(crate) fn poll_output(&mut self, now: Instant) -> Output {
        if self.transmits.is_empty() && self.events.is_empty() {
            self.pump(now);
        }
        if let Some((s, d, t, e)) = self.transmits.pop_front() {
            return Output::Transmit(s, d, t, e);
        }
        if let Some(e) = self.events.pop_front() {
            return Output::Event(e);
        }
        let mut t = now + Duration::from_secs(1);
        let mut min = |x: Option<Instant>| {
            if let Some(x) = x {
                t = t.min(x);
            }
        };
        min(self.ice.poll_timeout());
        min(self.dtls.as_ref().and_then(Connection::poll_timeout));
        min(self.rtcp.dtls.as_ref().and_then(Connection::poll_timeout));
        min(self.sctp.as_ref().and_then(Association::poll_timeout));
        min(self.tp_timeout());
        min(self.keepalive_timeout(now));
        min(self.fwd.fail_at);
        if self.srtp_tx.is_some() || self.tp_any_srtp() {
            min(self.next_rtcp);
            min(self.next_stats);
            min(self
                .bwe
                .as_ref()
                .and_then(BandwidthEstimator::probe_timeout));
            min(self.pacer_timeout(now));
            min(self.xt.cc.merge.waiting());
            for r in self.recv.values() {
                min(r.stream.poll_timeout());
                if let Some(j) = &r.jitter {
                    min(j.buf.poll_timeout());
                }
                if let Some(v) = &r.video {
                    min(v.buf.poll_timeout());
                    min(v.hole_at);
                }
            }
            if self.ccfb && !self.recv.is_empty() {
                min(Some(now + akio_rtp::CCFB_FEEDBACK_INTERVAL));
            } else if self.ext.id_of(Extension::TransportCc).is_some() && !self.recv.is_empty() {
                min(Some(now + akio_rtp::TWCC_FEEDBACK_INTERVAL));
            }
        }
        Output::Timeout(t.max(now))
    }
}

/// A RED payload (RFC 2198) of the Opus `payload` at RTP time `ts`, with the newest of the
/// earlier payloads in `hist` (up to `n`, oldest first) as redundancy while their timestamp
/// offsets fit 14 bits and the packet fits the MTU, as libwebrtc builds it (the redundant
/// blocks are always the packets right before, which receivers rely on); `payload` then
/// joins `hist`, which keeps the last `n`.
fn opus_red_payload(
    hist: &mut VecDeque<(u32, Vec<u8>)>,
    pt: u8,
    ts: u32,
    payload: &[u8],
    n: usize,
) -> Vec<u8> {
    use akio_rtp::fec::red::{RedBlock, write};
    let mut room = RTP_PAYLOAD_MTU.saturating_sub(payload.len() + 1);
    let mut take = 0;
    for (t, d) in hist.iter().rev() {
        let off = ts.wrapping_sub(*t);
        if take == n || off == 0 || off >= 1 << 14 || d.len() >= 1024 || d.len() + 4 > room {
            break;
        }
        room -= d.len() + 4;
        take += 1;
    }
    let mut blocks: Vec<RedBlock<'_>> = hist
        .iter()
        .skip(hist.len() - take)
        .map(|(t, d)| RedBlock {
            pt,
            timestamp_offset: ts.wrapping_sub(*t) as u16,
            data: d,
        })
        .collect();
    blocks.push(RedBlock {
        pt,
        timestamp_offset: 0,
        data: payload,
    });
    let out = write(&blocks);
    hist.push_back((ts, payload.to_vec()));
    while hist.len() > n {
        hist.pop_front();
    }
    out
}

/// Whether an SRTP packet's header extension is marked as cryptex (RFC 9335 §5.1:
/// `0xC0DE` or `0xC2DE`; the header itself is in the clear).
fn is_cryptex(p: &[u8]) -> bool {
    let Some(&b0) = p.first() else {
        return false;
    };
    let at = 12 + 4 * usize::from(b0 & 0x0f);
    b0 & 0x10 != 0 && matches!(p.get(at..at + 2), Some([0xc0 | 0xc2, 0xde]))
}

/// The fields of a received media packet that [`Rtc::deliver`] needs.
struct Pkt<'a> {
    ssrc: u32,
    seq: u16,
    pt: u8,
    ts: u32,
    marker: bool,
    rid: Option<&'a str>,
    /// A retransmission (RTX).
    rtx: bool,
    /// Its header extensions (RTP mode hands them on).
    ext: Option<&'a ExtensionValues>,
}

/// The receive stream of `ssrc` on `line`, made on first use (`None`: too many streams).
fn recv_entry<'a>(
    recv: &'a mut HashMap<u32, Recv>,
    media: &[MediaLine],
    line: usize,
    ssrc: u32,
    clock: u32,
) -> Option<&'a mut Recv> {
    if recv.len() >= MAX_RECV_STREAMS && !recv.contains_key(&ssrc) {
        return None;
    }
    let l = media.get(line)?;
    let nack = l.codecs.iter().any(|c| c.fb.iter().any(|f| f == "nack"));
    let receipts = !l.xr_blocks.is_empty();
    Some(recv.entry(ssrc).or_insert_with(|| Recv {
        line,
        stream: {
            let mut s = RecvStream::new(ssrc, clock, nack);
            if receipts {
                s.enable_receipt_log(receipts::RECEIPT_LOG_CAPACITY);
            }
            s
        },
        assembler: None,
        rid: None,
        burst: None,
        jitter: None,
        video: None,
        audio_rate: (0, 0),
        audio_ptime: receipts::PacketTime::default(),
        reported_lost: VecDeque::new(),
        late_arrived: Vec::new(),
        keyframe: keyframe::KeyframeNeed::default(),
    }))
}

/// Sections of an answer, in the offer's order.
#[derive(Debug)]
enum Section {
    App(Mid, bool),
    Line(Mid),
    Rejected(Media, Mid),
}

fn rejected(m: &Media, mid: Mid) -> Media {
    Media {
        kind: m.kind.clone(),
        port: 0,
        proto: m.proto.clone(),
        fmts: if m.fmts.is_empty() {
            vec!["0".into()]
        } else {
            m.fmts.clone()
        },
        attrs: vec![Attr::kv("mid", mid.as_str()), Attr::flag("inactive")],
    }
}

/// Numeric mids sort numerically, others after them.
fn mid_order(m: &Mid) -> (usize, String) {
    match m.as_str().parse::<usize>() {
        Ok(n) => (n, String::new()),
        Err(_) => (usize::MAX, m.as_str().to_owned()),
    }
}

fn read_ssrcs(line: &mut MediaLine, m: &Media) {
    let mut ssrcs = Vec::new();
    for v in m.all("ssrc") {
        if let Some(Ok(s)) = v.split_whitespace().next().map(str::parse::<u32>) {
            if !ssrcs.contains(&s) && ssrcs.len() < 32 {
                ssrcs.push(s);
            }
        }
    }
    line.remote_rtx.clear();
    line.remote_fec.clear();
    for v in m.all("ssrc-group") {
        let mut f = v.split_whitespace();
        let kind = f.next();
        let a = f.next().and_then(|x| x.parse::<u32>().ok());
        let b = f.next().and_then(|x| x.parse::<u32>().ok());
        if let (Some(a), Some(b)) = (a, b) {
            match kind {
                Some("FID") if line.remote_rtx.len() < 32 => {
                    line.remote_rtx.entry(b).or_insert(a);
                }
                Some("FEC-FR") if line.remote_fec.len() < 32 => {
                    line.remote_fec.insert(b, a);
                }
                _ => {}
            }
        }
    }
    line.remote_ssrcs = ssrcs;
}

/// Whether a remote media section asks for XR receiver reference times (`a=rtcp-xr` with
/// `rcvr-rtt`, RFC 3611 §5.1, or libwebrtc's `rrtr` feedback) and we offer them.
fn remote_xr(cfg: &ConfigInner, m: &Media, codecs: &[CodecParams]) -> bool {
    cfg.xr
        && (m.all("rtcp-xr").any(|v| v.contains("rcvr-rtt"))
            || codecs.iter().any(|c| c.fb.iter().any(|f| f == FB_RRTR)))
}

fn abs_send_time_now() -> u32 {
    let d = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    akio_rtp::abs_send_time(d)
}

mod cc;
mod channels;
mod ecn;
mod ecn_fb;
mod feedback;
mod forward;
mod keyframe;
mod latch;
mod pacing;
mod playout;
mod receipts;
mod rtcp_mux;
mod sdes;
mod transports;
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) use sdes::fuzz_crypto_line;

use receipts::{line_xr_blocks, remote_xr_blocks};
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_ecn;
#[cfg(test)]
mod tests_forward;
#[cfg(test)]
mod tests_mux;
#[cfg(test)]
mod tests_pacing;
#[cfg(test)]
mod tests_transports;
