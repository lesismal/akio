//! Trackers: the HTTP (BEP 3, compact peers BEP 23, IPv6 peers BEP 7) and UDP (BEP 15)
//! protocols, announce and scrape, as codecs ([`http`], [`udp`]), a [`TrackerClient`] that
//! speaks both on a `akio` engine, and a [`TrackerServer`] that serves both from one in-memory
//! swarm store (a akio-http service and a UDP acceptor).

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use akio::Engine;
use akio_core::{Acceptor, Conn, ConnInner, Handler};

use crate::client::PeerFilter;

use crate::bencode::{self, Value};
use crate::metainfo::{InfoHash, sha1};
use crate::wire::{PeerId, compact_peers, parse_compact_peers};

/// The `event` of an announce.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Event {
    /// A regular update.
    #[default]
    None,
    /// The download finished.
    Completed,
    /// The first announce.
    Started,
    /// Leaving the swarm.
    Stopped,
}

impl Event {
    fn http(self) -> Option<&'static str> {
        match self {
            Event::None => None,
            Event::Completed => Some("completed"),
            Event::Started => Some("started"),
            Event::Stopped => Some("stopped"),
        }
    }

    fn udp(self) -> u32 {
        match self {
            Event::None => 0,
            Event::Completed => 1,
            Event::Started => 2,
            Event::Stopped => 3,
        }
    }

    fn from_udp(n: u32) -> Event {
        match n {
            1 => Event::Completed,
            2 => Event::Started,
            3 => Event::Stopped,
            _ => Event::None,
        }
    }

    fn from_http(s: &str) -> Event {
        match s {
            "completed" => Event::Completed,
            "started" => Event::Started,
            "stopped" => Event::Stopped,
            _ => Event::None,
        }
    }
}

/// An announce.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AnnounceRequest {
    /// The torrent.
    pub info_hash: InfoHash,
    /// Our peer ID.
    pub peer_id: PeerId,
    /// Our listen port.
    pub port: u16,
    /// Bytes uploaded this session.
    pub uploaded: u64,
    /// Bytes downloaded this session.
    pub downloaded: u64,
    /// Bytes still missing.
    pub left: u64,
    /// The event.
    pub event: Event,
    /// Peers wanted (-1: the tracker's default).
    pub num_want: i32,
    /// A random key identifying us across IP changes.
    pub key: u32,
}

impl AnnounceRequest {
    /// A `started` announce of `info_hash` with nothing transferred.
    pub fn new(info_hash: InfoHash, peer_id: PeerId, port: u16, left: u64) -> AnnounceRequest {
        AnnounceRequest {
            info_hash,
            peer_id,
            port,
            uploaded: 0,
            downloaded: 0,
            left,
            event: Event::Started,
            num_want: 50,
            key: 0,
        }
    }
}

/// A tracker's answer to an announce.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AnnounceResponse {
    /// Seconds until the next announce.
    pub interval: u32,
    /// `min interval`, if given.
    pub min_interval: Option<u32>,
    /// Peers.
    pub peers: Vec<SocketAddr>,
    /// Seeders (`complete`).
    pub seeders: Option<u32>,
    /// Leechers (`incomplete`).
    pub leechers: Option<u32>,
    /// `warning message`.
    pub warning: Option<String>,
}

/// Scrape statistics of one torrent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ScrapeStats {
    /// Seeders.
    pub complete: u32,
    /// Completed downloads.
    pub downloaded: u32,
    /// Leechers.
    pub incomplete: u32,
}

/// Why an announce or scrape failed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TrackerError {
    /// The tracker refused (`failure reason`, or a UDP error message).
    Failure(String),
    /// The answer was malformed.
    Protocol(&'static str),
    /// The URL is not one this client speaks.
    BadUrl(String),
    /// Network failure.
    Io(String),
    /// No answer in time.
    Timeout,
}

impl fmt::Display for TrackerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TrackerError::Failure(m) => write!(f, "tracker: failure: {m}"),
            TrackerError::Protocol(m) => write!(f, "tracker: protocol: {m}"),
            TrackerError::BadUrl(u) => write!(f, "tracker: bad url {u}"),
            TrackerError::Io(e) => write!(f, "tracker: io: {e}"),
            TrackerError::Timeout => f.write_str("tracker: timeout"),
        }
    }
}

impl std::error::Error for TrackerError {}

fn percent_bytes(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 3);
    for &c in b {
        if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~') {
            s.push(char::from(c));
        } else {
            s.push_str(&format!("%{c:02X}"));
        }
    }
    s
}

fn unpercent(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let h = crate::metainfo::hexval(*b.get(i + 1)?)?;
                let l = crate::metainfo::hexval(*b.get(i + 2)?)?;
                out.push((h << 4) | l);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Some(out)
}

/// The HTTP tracker protocol.
pub mod http {
    use super::*;

    /// The announce URL for `req` at tracker `base` (which may have a query already).
    pub fn announce_url(base: &str, req: &AnnounceRequest) -> String {
        let sep = if base.contains('?') { '&' } else { '?' };
        let mut u = format!(
            "{base}{sep}info_hash={}&peer_id={}&port={}&uploaded={}&downloaded={}&left={}&compact=1&numwant={}&key={:08x}",
            percent_bytes(&req.info_hash.0),
            percent_bytes(&req.peer_id),
            req.port,
            req.uploaded,
            req.downloaded,
            req.left,
            req.num_want.max(0),
            req.key
        );
        if let Some(e) = req.event.http() {
            u.push_str("&event=");
            u.push_str(e);
        }
        u
    }

    /// The scrape URL of an announce URL (`.../announce` -> `.../scrape`), BEP 48.
    pub fn scrape_url(announce: &str, hashes: &[InfoHash]) -> Option<String> {
        let (path, query) = announce
            .split_once('?')
            .map_or((announce, None), |(p, q)| (p, Some(q)));
        let slash = path.rfind('/')?;
        let last = &path[slash + 1..];
        let rest = last.strip_prefix("announce")?;
        let mut u = format!("{}/scrape{rest}", &path[..slash]);
        let mut sep = '?';
        if let Some(q) = query {
            u.push('?');
            u.push_str(q);
            sep = '&';
        }
        for h in hashes {
            u.push(sep);
            u.push_str("info_hash=");
            u.push_str(&percent_bytes(&h.0));
            sep = '&';
        }
        Some(u)
    }

    /// Parses an announce response body.
    pub fn parse_announce(body: &[u8]) -> Result<AnnounceResponse, TrackerError> {
        let v = bencode::decode(body)
            .map_err(|_| TrackerError::Protocol("response is not bencoded"))?;
        if let Some(f) = v.bytes_at("failure reason") {
            return Err(TrackerError::Failure(
                String::from_utf8_lossy(f).into_owned(),
            ));
        }
        let mut r = AnnounceResponse {
            interval: v
                .int("interval")
                .and_then(|i| u32::try_from(i).ok())
                .ok_or(TrackerError::Protocol("no interval"))?,
            min_interval: v.int("min interval").and_then(|i| u32::try_from(i).ok()),
            seeders: v.int("complete").and_then(|i| u32::try_from(i).ok()),
            leechers: v.int("incomplete").and_then(|i| u32::try_from(i).ok()),
            warning: v.str_at("warning message").map(str::to_owned),
            peers: Vec::new(),
        };
        match v.get("peers") {
            Some(Value::Bytes(b)) => r.peers = parse_compact_peers(b, false),
            Some(Value::List(l)) => {
                for p in l {
                    let ip = p.str_at("ip").and_then(|s| s.parse::<IpAddr>().ok());
                    let port = p.int("port").and_then(|n| u16::try_from(n).ok());
                    if let (Some(ip), Some(port)) = (ip, port) {
                        r.peers.push(SocketAddr::new(ip, port));
                    }
                }
            }
            _ => {}
        }
        if let Some(b) = v.bytes_at("peers6") {
            r.peers.extend(parse_compact_peers(b, true));
        }
        Ok(r)
    }

    /// Parses a scrape response body.
    pub fn parse_scrape(body: &[u8]) -> Result<HashMap<InfoHash, ScrapeStats>, TrackerError> {
        let v = bencode::decode(body)
            .map_err(|_| TrackerError::Protocol("response is not bencoded"))?;
        if let Some(f) = v.bytes_at("failure reason") {
            return Err(TrackerError::Failure(
                String::from_utf8_lossy(f).into_owned(),
            ));
        }
        let files = v
            .get("files")
            .and_then(Value::as_dict)
            .ok_or(TrackerError::Protocol("no files"))?;
        let mut out = HashMap::new();
        for (k, s) in files {
            let Ok(h) = <[u8; 20]>::try_from(k.as_slice()) else {
                continue;
            };
            let n = |key| s.int(key).and_then(|i| u32::try_from(i).ok()).unwrap_or(0);
            out.insert(
                InfoHash(h),
                ScrapeStats {
                    complete: n("complete"),
                    downloaded: n("downloaded"),
                    incomplete: n("incomplete"),
                },
            );
        }
        Ok(out)
    }

    /// Reads an announce as a tracker server does (fib's): `compact` unless `compact=0`, a
    /// missing `left` a leecher (`u64::MAX`), a missing `numwant` -1 (the tracker's default);
    /// the error is the failure reason for the client.
    pub(crate) fn parse_announce_strict(
        query: &str,
    ) -> Result<(AnnounceRequest, bool), &'static str> {
        let mut ih = None;
        let mut pid = None;
        let mut req = AnnounceRequest::new(InfoHash::default(), [0; 20], 0, u64::MAX);
        req.event = Event::None;
        req.num_want = -1;
        let mut compact = true;
        let mut port: Option<u16> = None;
        let num = |t: &str| t.parse::<u64>().map_err(|_| "invalid number");
        for kv in query.split('&').filter(|kv| !kv.is_empty()) {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            let raw = unpercent(v).ok_or("invalid query string")?;
            let txt = String::from_utf8_lossy(&raw);
            match k {
                "info_hash" => {
                    let h =
                        <[u8; 20]>::try_from(raw.as_slice()).map_err(|_| "invalid info_hash")?;
                    if ih.replace(InfoHash(h)).is_some() {
                        return Err("invalid info_hash");
                    }
                }
                "peer_id" => {
                    let id = <[u8; 20]>::try_from(raw.as_slice()).map_err(|_| "invalid peer_id")?;
                    if pid.replace(id).is_some() {
                        return Err("invalid peer_id");
                    }
                }
                "port" => port = Some(txt.parse().map_err(|_| "invalid port")?),
                "key" if !raw.is_empty() => {
                    // Our client writes the key in hex; some clients send decimal, and others
                    // (e.g. aria2) send arbitrary opaque bytes/strings per BEP 3.
                    req.key = txt
                        .parse::<u32>()
                        .or_else(|_| u32::from_str_radix(txt.trim_start_matches("0x"), 16))
                        .unwrap_or_else(|_| {
                            let mut h: u32 = 0x811c_9dc5;
                            for &b in &raw {
                                h ^= u32::from(b);
                                h = h.wrapping_mul(0x0100_0193);
                            }
                            h.max(1)
                        });
                }
                "uploaded" if !txt.is_empty() => req.uploaded = num(&txt)?,
                "downloaded" if !txt.is_empty() => req.downloaded = num(&txt)?,
                "left" if !txt.is_empty() => req.left = num(&txt)?,
                "event" => {
                    req.event = match &*txt {
                        "" | "empty" | "paused" => Event::None,
                        "completed" => Event::Completed,
                        "started" => Event::Started,
                        "stopped" => Event::Stopped,
                        _ => return Err("invalid event"),
                    }
                }
                "numwant" if !txt.is_empty() => {
                    let n: i64 = txt.parse().map_err(|_| "invalid number")?;
                    req.num_want = n.clamp(-1, i64::from(i32::MAX)) as i32;
                }
                "compact" => compact = txt != "0",
                _ => {}
            }
        }
        req.info_hash = ih.ok_or("invalid info_hash")?;
        req.peer_id = pid.ok_or("invalid peer_id")?;
        req.port = port.ok_or("invalid port")?;
        Ok((req, compact))
    }

    /// Parses the query of an announce (server side): `None` if a required field is missing.
    pub fn parse_announce_query(query: &str) -> Option<(AnnounceRequest, bool)> {
        let mut ih = None;
        let mut pid = None;
        let mut req = AnnounceRequest::new(InfoHash::default(), [0; 20], 0, 0);
        req.event = Event::None;
        let mut compact = false;
        let mut port = None;
        for kv in query.split('&') {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            let raw = unpercent(v)?;
            let txt = String::from_utf8_lossy(&raw);
            match k {
                "info_hash" => ih = <[u8; 20]>::try_from(raw.as_slice()).ok().map(InfoHash),
                "peer_id" => pid = <[u8; 20]>::try_from(raw.as_slice()).ok(),
                "port" => port = txt.parse().ok(),
                "uploaded" => req.uploaded = txt.parse().unwrap_or(0),
                "downloaded" => req.downloaded = txt.parse().unwrap_or(0),
                "left" => req.left = txt.parse().unwrap_or(0),
                "event" => req.event = Event::from_http(&txt),
                "numwant" => req.num_want = txt.parse().unwrap_or(50),
                "compact" => compact = txt == "1",
                _ => {}
            }
        }
        req.info_hash = ih?;
        req.peer_id = pid?;
        req.port = port?;
        Some((req, compact))
    }
}

/// The UDP tracker protocol (BEP 15).
pub mod udp {
    use super::*;

    /// The magic `protocol_id` of a connect request.
    pub const PROTOCOL_ID: u64 = 0x0417_2710_1980;
    /// Action: connect.
    pub const CONNECT: u32 = 0;
    /// Action: announce.
    pub const ANNOUNCE: u32 = 1;
    /// Action: scrape.
    pub const SCRAPE: u32 = 2;
    /// Action: error.
    pub const ERROR: u32 = 3;

    fn u32_at(b: &[u8], i: usize) -> u32 {
        u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
    }

    fn u64_at(b: &[u8], i: usize) -> u64 {
        let mut w = [0u8; 8];
        w.copy_from_slice(&b[i..i + 8]);
        u64::from_be_bytes(w)
    }

    /// A connect request.
    pub fn connect_request(tid: u32) -> Vec<u8> {
        let mut b = Vec::with_capacity(16);
        b.extend_from_slice(&PROTOCOL_ID.to_be_bytes());
        b.extend_from_slice(&CONNECT.to_be_bytes());
        b.extend_from_slice(&tid.to_be_bytes());
        b
    }

    /// An announce request.
    pub fn announce_request(conn_id: u64, tid: u32, r: &AnnounceRequest) -> Vec<u8> {
        let mut b = Vec::with_capacity(98);
        b.extend_from_slice(&conn_id.to_be_bytes());
        b.extend_from_slice(&ANNOUNCE.to_be_bytes());
        b.extend_from_slice(&tid.to_be_bytes());
        b.extend_from_slice(&r.info_hash.0);
        b.extend_from_slice(&r.peer_id);
        b.extend_from_slice(&r.downloaded.to_be_bytes());
        b.extend_from_slice(&r.left.to_be_bytes());
        b.extend_from_slice(&r.uploaded.to_be_bytes());
        b.extend_from_slice(&r.event.udp().to_be_bytes());
        b.extend_from_slice(&0u32.to_be_bytes()); // ip: the sender's
        b.extend_from_slice(&r.key.to_be_bytes());
        b.extend_from_slice(&r.num_want.to_be_bytes());
        b.extend_from_slice(&r.port.to_be_bytes());
        b
    }

    /// A scrape request.
    pub fn scrape_request(conn_id: u64, tid: u32, hashes: &[InfoHash]) -> Vec<u8> {
        let mut b = Vec::with_capacity(16 + 20 * hashes.len());
        b.extend_from_slice(&conn_id.to_be_bytes());
        b.extend_from_slice(&SCRAPE.to_be_bytes());
        b.extend_from_slice(&tid.to_be_bytes());
        for h in hashes {
            b.extend_from_slice(&h.0);
        }
        b
    }

    /// A reply from a tracker.
    #[derive(Clone, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum Reply {
        /// To a connect.
        Connect {
            /// Transaction ID.
            tid: u32,
            /// The connection ID to use for a minute.
            conn_id: u64,
        },
        /// To an announce.
        Announce {
            /// Transaction ID.
            tid: u32,
            /// The answer.
            resp: AnnounceResponse,
        },
        /// To a scrape: stats in request order.
        Scrape {
            /// Transaction ID.
            tid: u32,
            /// Per torrent.
            stats: Vec<ScrapeStats>,
        },
        /// An error.
        Error {
            /// Transaction ID.
            tid: u32,
            /// Message.
            message: String,
        },
    }

    /// Parses a tracker's reply; `v6` says whether peers are 18-byte IPv6 entries.
    pub fn parse_reply(b: &[u8], v6: bool) -> Result<Reply, TrackerError> {
        if b.len() < 8 {
            return Err(TrackerError::Protocol("short reply"));
        }
        let (action, tid) = (u32_at(b, 0), u32_at(b, 4));
        match action {
            CONNECT if b.len() >= 16 => Ok(Reply::Connect {
                tid,
                conn_id: u64_at(b, 8),
            }),
            ANNOUNCE if b.len() >= 20 => Ok(Reply::Announce {
                tid,
                resp: AnnounceResponse {
                    interval: u32_at(b, 8),
                    leechers: Some(u32_at(b, 12)),
                    seeders: Some(u32_at(b, 16)),
                    peers: parse_compact_peers(&b[20..], v6),
                    ..AnnounceResponse::default()
                },
            }),
            SCRAPE => Ok(Reply::Scrape {
                tid,
                stats: b[8..]
                    .chunks_exact(12)
                    .map(|c| ScrapeStats {
                        complete: u32_at(c, 0),
                        downloaded: u32_at(c, 4),
                        incomplete: u32_at(c, 8),
                    })
                    .collect(),
            }),
            ERROR => Ok(Reply::Error {
                tid,
                message: String::from_utf8_lossy(&b[8..]).into_owned(),
            }),
            _ => Err(TrackerError::Protocol("unknown action")),
        }
    }

    /// A request to a tracker (server side).
    #[derive(Clone, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum Request {
        /// Connect.
        Connect {
            /// Transaction ID.
            tid: u32,
        },
        /// Announce.
        Announce {
            /// Connection ID.
            conn_id: u64,
            /// Transaction ID.
            tid: u32,
            /// The announce.
            req: AnnounceRequest,
        },
        /// Scrape.
        Scrape {
            /// Connection ID.
            conn_id: u64,
            /// Transaction ID.
            tid: u32,
            /// Torrents.
            hashes: Vec<InfoHash>,
        },
    }

    /// Parses a request (server side).
    pub fn parse_request(b: &[u8]) -> Result<Request, TrackerError> {
        if b.len() < 16 {
            return Err(TrackerError::Protocol("short request"));
        }
        let conn_id = u64_at(b, 0);
        let (action, tid) = (u32_at(b, 8), u32_at(b, 12));
        match action {
            CONNECT if conn_id == PROTOCOL_ID => Ok(Request::Connect { tid }),
            ANNOUNCE if b.len() >= 98 => {
                let mut ih = [0u8; 20];
                ih.copy_from_slice(&b[16..36]);
                let mut pid = [0u8; 20];
                pid.copy_from_slice(&b[36..56]);
                let mut req = AnnounceRequest::new(
                    InfoHash(ih),
                    pid,
                    u16::from_be_bytes([b[96], b[97]]),
                    u64_at(b, 64),
                );
                req.downloaded = u64_at(b, 56);
                req.uploaded = u64_at(b, 72);
                req.event = Event::from_udp(u32_at(b, 80));
                req.key = u32_at(b, 88);
                req.num_want = u32_at(b, 92) as i32;
                Ok(Request::Announce { conn_id, tid, req })
            }
            SCRAPE => Ok(Request::Scrape {
                conn_id,
                tid,
                hashes: b[16..]
                    .chunks_exact(20)
                    .take(74)
                    .map(|c| {
                        let mut h = [0u8; 20];
                        h.copy_from_slice(c);
                        InfoHash(h)
                    })
                    .collect(),
            }),
            _ => Err(TrackerError::Protocol("bad request")),
        }
    }
}

type AnnounceDone = Box<dyn FnOnce(Result<AnnounceResponse, TrackerError>) + Send>;
type ScrapeDone = Box<dyn FnOnce(Result<HashMap<InfoHash, ScrapeStats>, TrackerError>) + Send>;

enum Done {
    Announce(AnnounceDone),
    Scrape(ScrapeDone),
}

enum UdpWhat {
    Announce(AnnounceRequest),
    Scrape(Vec<InfoHash>),
}

struct UdpTxn {
    what: UdpWhat,
    v6: bool,
    tid: u32,
    conn: Option<Arc<ConnInner>>,
    packet: Vec<u8>,
    connected: bool,
    deadline: Instant,
    tries: u32,
    done: Option<Done>,
}

struct TrackerInner {
    engine: Arc<Engine>,
    http: akio_http::client::Client,
    txns: Mutex<HashMap<u64, UdpTxn>>,
    next: std::sync::atomic::AtomicU64,
    timeout: Duration,
    retries: u32,
    /// Address policy for HTTP tracker hosts (and UDP after resolution); `None` allows only
    /// globally routable addresses.
    filter: RwLock<Option<PeerFilter>>,
}

/// Announces and scrapes over HTTP(S) (through akio-http's client) and UDP (BEP 15, on
/// sockets of the engine's UDP client threads). Cheap to clone.
#[derive(Clone)]
pub struct TrackerClient {
    inner: Arc<TrackerInner>,
}

impl fmt::Debug for TrackerClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrackerClient").finish_non_exhaustive()
    }
}

impl TrackerClient {
    /// A client on `engine` (started, with client threads for HTTP and UDP client threads for
    /// UDP trackers). A UDP request is sent again after `timeout`, doubling, `retries` times.
    pub fn new(engine: Arc<Engine>, timeout: Duration, retries: u32) -> TrackerClient {
        let inner = Arc::new(TrackerInner {
            http: akio_http::client::Client::new(engine.clone()),
            engine,
            txns: Mutex::new(HashMap::new()),
            next: std::sync::atomic::AtomicU64::new(1),
            timeout,
            retries,
            filter: RwLock::new(None),
        });
        let weak = Arc::downgrade(&inner);
        let _ = std::thread::Builder::new()
            .name("akio-bt-tracker".into())
            .spawn(move || retransmit_loop(&weak));
        TrackerClient { inner }
    }

    /// Replaces the tracker destination policy (default: only globally routable addresses).
    /// A filter returning `true` for an address allows it, so a local-network tracker needs
    /// an explicit one; `None` returns to the default.
    pub fn set_filter(&self, filter: Option<PeerFilter>) {
        *self.inner.filter.write().unwrap_or_else(|p| p.into_inner()) = filter;
    }

    /// Resolves `url`'s host and checks every address with the tracker filter (default:
    /// globally routable only) before the HTTP request is issued.
    fn http_get(
        &self,
        url: String,
        done: impl FnOnce(Result<akio_http::client::ClientResponse, TrackerError>) + Send + 'static,
    ) {
        let Some((host, port)) = http_host_port(&url) else {
            return done(Err(TrackerError::BadUrl(url)));
        };
        let me = self.clone();
        akio::dns::resolve(&host, port, move |r| {
            let addrs = match r {
                Ok(a) => a,
                Err(e) => return done(Err(TrackerError::Io(e.to_string()))),
            };
            let filter = me
                .inner
                .filter
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            if addrs.is_empty()
                || !addrs
                    .iter()
                    .all(|a| tracker_address_allowed(a, filter.as_ref()))
            {
                return done(Err(TrackerError::Io(
                    "tracker host is not globally routable".into(),
                )));
            }
            drop(filter);
            me.inner
                .http
                .request(akio_http::client::ClientRequest::get(&url), move |r| {
                    done(match r {
                        Ok(resp) => Ok(resp),
                        Err(e) => Err(TrackerError::Io(e.to_string())),
                    });
                });
        });
    }

    /// Announces `req` to `url` (`http://`, `https://` or `udp://`); `done` runs once, on an
    /// I/O, timer or resolver thread. Never blocks: a tracker given by host name is resolved
    /// off the calling thread ([`akio::dns`], by akio-http's client for HTTP(S) and here for
    /// UDP), so it may be called from an I/O thread.
    pub fn announce(
        &self,
        url: &str,
        req: &AnnounceRequest,
        done: impl FnOnce(Result<AnnounceResponse, TrackerError>) + Send + 'static,
    ) {
        if url.starts_with("http://") || url.starts_with("https://") {
            let u = http::announce_url(url, req);
            self.http_get(u, move |r| match r {
                Ok(resp) if resp.status == 200 => done(http::parse_announce(&resp.body)),
                Ok(resp) => done(Err(TrackerError::Io(format!(
                    "http status {}",
                    resp.status
                )))),
                Err(e) => done(Err(e)),
            });
        } else if let Some(hp) = url.strip_prefix("udp://") {
            self.udp(
                hp,
                UdpWhat::Announce(req.clone()),
                Done::Announce(Box::new(done)),
            );
        } else {
            done(Err(TrackerError::BadUrl(url.to_owned())));
        }
    }

    /// Scrapes `hashes` at the tracker whose announce URL is `url`. Never blocks, like
    /// [`announce`](Self::announce).
    pub fn scrape(
        &self,
        url: &str,
        hashes: &[InfoHash],
        done: impl FnOnce(Result<HashMap<InfoHash, ScrapeStats>, TrackerError>) + Send + 'static,
    ) {
        if url.starts_with("http://") || url.starts_with("https://") {
            let Some(u) = http::scrape_url(url, hashes) else {
                return done(Err(TrackerError::BadUrl(url.to_owned())));
            };
            self.http_get(u, move |r| match r {
                Ok(resp) if resp.status == 200 => done(http::parse_scrape(&resp.body)),
                Ok(resp) => done(Err(TrackerError::Io(format!(
                    "http status {}",
                    resp.status
                )))),
                Err(e) => done(Err(e)),
            });
        } else if let Some(hp) = url.strip_prefix("udp://") {
            self.udp(
                hp,
                UdpWhat::Scrape(hashes.to_vec()),
                Done::Scrape(Box::new(done)),
            );
        } else {
            done(Err(TrackerError::BadUrl(url.to_owned())));
        }
    }

    /// Starts a UDP exchange: resolves the tracker's host off the calling thread
    /// ([`akio::dns::resolve`]; IP literals at once), then dials.
    fn udp(&self, hostport: &str, what: UdpWhat, done: Done) {
        let hp = hostport.split('/').next().unwrap_or(hostport);
        let parsed = hp
            .rsplit_once(':')
            .and_then(|(h, p)| Some((h.to_owned(), p.parse::<u16>().ok()?)));
        let Some((host, port)) = parsed else {
            return fail(done, TrackerError::BadUrl(hostport.to_owned()));
        };
        let (me, bad) = (self.clone(), hostport.to_owned());
        akio::dns::resolve(&host, port, move |r| match r {
            Ok(addrs) => {
                let filter = me
                    .inner
                    .filter
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                match addrs
                    .into_iter()
                    .find(|a| tracker_address_allowed(a, filter.as_ref()))
                {
                    Some(addr) => me.udp_to(addr, what, done),
                    None => fail(
                        done,
                        TrackerError::Io("tracker host is not globally routable".into()),
                    ),
                }
            }
            Err(_) => fail(done, TrackerError::BadUrl(bad)),
        });
    }

    fn udp_to(&self, addr: SocketAddr, what: UdpWhat, done: Done) {
        let id = self.inner.next.fetch_add(1, Ordering::Relaxed);
        let tid = crate::rand_u32();
        let packet = udp::connect_request(tid);
        self.inner
            .txns
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(
                id,
                UdpTxn {
                    what,
                    v6: addr.is_ipv6(),
                    tid,
                    conn: None,
                    packet,
                    connected: false,
                    deadline: Instant::now() + self.inner.timeout,
                    tries: 0,
                    done: Some(done),
                },
            );
        let weak = Arc::downgrade(&self.inner);
        let weak2 = weak.clone();
        self.inner
            .engine
            .dial_udp(addr, UdpAcceptor { inner: weak, id }, move |e| {
                if let Some(inner) = weak2.upgrade() {
                    let t = inner
                        .txns
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .remove(&id);
                    if let Some(mut t) = t {
                        if let Some(d) = t.done.take() {
                            fail(d, TrackerError::Io(e.to_string()));
                        }
                    }
                }
            });
    }
}

/// Whether a tracker address passes `filter`; without one only globally routable addresses
/// are allowed.
fn tracker_address_allowed(addr: &SocketAddr, filter: Option<&PeerFilter>) -> bool {
    match filter {
        Some(f) => {
            let a = crate::port::canonical(*addr);
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&a))).unwrap_or(false)
        }
        None => crate::client::limits::globally_routable(addr.ip().to_canonical()),
    }
}

/// The host and port of an `http://` or `https://` URL.
fn http_host_port(url: &str) -> Option<(String, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let default_port = match scheme {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
    if let Some(v6) = authority.strip_prefix('[') {
        let (host, after) = v6.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => default_port,
            None => return None,
        };
        return (!host.is_empty()).then(|| (host.to_owned(), port));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().ok()?),
        None => (authority, default_port),
    };
    (!host.is_empty()).then(|| (host.to_owned(), port))
}

fn fail(done: Done, e: TrackerError) {
    match done {
        Done::Announce(d) => d(Err(e)),
        Done::Scrape(d) => d(Err(e)),
    }
}

fn retransmit_loop(weak: &Weak<TrackerInner>) {
    loop {
        std::thread::sleep(Duration::from_millis(100));
        let Some(inner) = weak.upgrade() else { return };
        let now = Instant::now();
        let mut failed = Vec::new();
        {
            let mut txns = inner.txns.lock().unwrap_or_else(|p| p.into_inner());
            let mut gone = Vec::new();
            for (id, t) in txns.iter_mut() {
                if now < t.deadline {
                    continue;
                }
                if t.tries >= inner.retries {
                    gone.push(*id);
                    continue;
                }
                t.tries += 1;
                t.deadline = now + inner.timeout * (1 << t.tries.min(8));
                if let Some(c) = &t.conn {
                    let _ = c.send(&t.packet);
                }
            }
            for id in gone {
                if let Some(mut t) = txns.remove(&id) {
                    if let Some(c) = &t.conn {
                        c.close();
                    }
                    if let Some(d) = t.done.take() {
                        failed.push(d);
                    }
                }
            }
        }
        for d in failed {
            fail(d, TrackerError::Timeout);
        }
    }
}

struct UdpAcceptor {
    inner: Weak<TrackerInner>,
    id: u64,
}

struct UdpHandler {
    inner: Weak<TrackerInner>,
    id: u64,
}

impl Acceptor for UdpAcceptor {
    type Handler = UdpHandler;
    fn on_open(&self, c: &Conn<UdpHandler>) -> UdpHandler {
        if let Some(inner) = self.inner.upgrade() {
            let mut txns = inner.txns.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(t) = txns.get_mut(&self.id) {
                t.conn = Some(c.inner().clone());
                let _ = c.send(&t.packet);
            } else {
                c.close();
            }
        }
        UdpHandler {
            inner: self.inner.clone(),
            id: self.id,
        }
    }
}

impl Handler for UdpHandler {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        let Some(inner) = self.inner.upgrade() else {
            return;
        };
        let mut txns = inner.txns.lock().unwrap_or_else(|p| p.into_inner());
        let Some(t) = txns.get_mut(&self.id) else {
            return;
        };
        let Ok(reply) = udp::parse_reply(data, t.v6) else {
            return;
        };
        let finish = |txns: &mut HashMap<u64, UdpTxn>, r: Result<Reply2, TrackerError>| {
            let d = txns.remove(&self.id).and_then(|mut t| t.done.take());
            (d, r)
        };
        let (d, r) = match reply {
            udp::Reply::Connect { tid, conn_id } if tid == t.tid && !t.connected => {
                t.connected = true;
                t.tid = crate::rand_u32();
                t.packet = match &t.what {
                    UdpWhat::Announce(req) => udp::announce_request(conn_id, t.tid, req),
                    UdpWhat::Scrape(h) => udp::scrape_request(conn_id, t.tid, h),
                };
                t.tries = 0;
                t.deadline = Instant::now() + inner.timeout;
                let _ = c.send(&t.packet);
                return;
            }
            udp::Reply::Announce { tid, resp } if tid == t.tid && t.connected => {
                finish(&mut txns, Ok(Reply2::Announce(resp)))
            }
            udp::Reply::Scrape { tid, stats } if tid == t.tid && t.connected => {
                let hashes = match &t.what {
                    UdpWhat::Scrape(h) => h.clone(),
                    UdpWhat::Announce(_) => Vec::new(),
                };
                finish(
                    &mut txns,
                    Ok(Reply2::Scrape(hashes.into_iter().zip(stats).collect())),
                )
            }
            udp::Reply::Error { tid, message } if tid == t.tid => {
                finish(&mut txns, Err(TrackerError::Failure(message)))
            }
            _ => return,
        };
        drop(txns);
        c.close();
        match (d, r) {
            (Some(Done::Announce(d)), Ok(Reply2::Announce(a))) => d(Ok(a)),
            (Some(Done::Scrape(d)), Ok(Reply2::Scrape(s))) => d(Ok(s)),
            (Some(d), Err(e)) => fail(d, e),
            (Some(d), Ok(_)) => fail(d, TrackerError::Protocol("unexpected reply")),
            (None, _) => {}
        }
    }

    fn on_close(&mut self, _c: &Conn<Self>, err: Option<akio_core::Error>) {
        let Some(inner) = self.inner.upgrade() else {
            return;
        };
        let t = inner
            .txns
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.id);
        if let Some(mut t) = t {
            if let Some(d) = t.done.take() {
                let e = err.map_or_else(|| "closed".to_owned(), |e| e.to_string());
                fail(d, TrackerError::Io(e));
            }
        }
    }
}

enum Reply2 {
    Announce(AnnounceResponse),
    Scrape(HashMap<InfoHash, ScrapeStats>),
}

// ---------------------------------------------------------------------------------------------
// Server

#[derive(Clone, Debug)]
struct PeerEntry {
    addr: SocketAddr,
    seeder: bool,
    seen: Instant,
    completed: bool,
    /// The announce key that authenticated this peer_id (0: fall back to the source IP).
    key: u32,
}

#[derive(Debug, Default)]
struct Swarm {
    peers: HashMap<PeerId, PeerEntry>,
    /// `(seen, id)` in announce order, oldest first: expiry pops from the front instead of
    /// scanning every peer. A peer that announced again has a later entry; earlier ones whose
    /// time no longer matches are skipped.
    order: VecDeque<(Instant, PeerId)>,
    seeders: u32,
    downloaded: u32,
}

impl Swarm {
    /// Drops peers not heard from for `ttl`: amortized O(1) per announce.
    fn expire(&mut self, now: Instant, ttl: Duration, count: &AtomicUsize) {
        while let Some(&(seen, id)) = self.order.front() {
            if now.duration_since(seen) < ttl {
                break;
            }
            self.order.pop_front();
            if self.peers.get(&id).is_some_and(|p| p.seen == seen) {
                self.remove(&id, count);
            }
        }
    }

    fn remove(&mut self, id: &PeerId, count: &AtomicUsize) {
        if let Some(p) = self.peers.remove(id) {
            count.fetch_sub(1, Ordering::Relaxed);
            if p.seeder {
                self.seeders -= 1;
            }
        }
    }

    /// Records `p` for `id`; `false` (nothing recorded) when it is new and the swarm, or every
    /// swarm together (`count` of `total`), is full.
    fn upsert(
        &mut self,
        id: PeerId,
        p: PeerEntry,
        max: usize,
        count: &AtomicUsize,
        total: usize,
    ) -> bool {
        let seen = p.seen;
        match self.peers.get_mut(&id) {
            Some(old) => {
                if old.seeder != p.seeder {
                    if p.seeder {
                        self.seeders += 1;
                    } else {
                        self.seeders -= 1;
                    }
                }
                *old = p;
            }
            None => {
                if self.peers.len() >= max {
                    return false;
                }
                if count.fetch_add(1, Ordering::Relaxed) >= total {
                    count.fetch_sub(1, Ordering::Relaxed);
                    return false;
                }
                if p.seeder {
                    self.seeders += 1;
                }
                self.peers.insert(id, p);
            }
        }
        self.order.push_back((seen, id));
        // Re-announces leave stale entries behind; compact once they dominate.
        if self.order.len() > 2 * self.peers.len() + 64 {
            let peers = &self.peers;
            self.order
                .retain(|(s, id)| peers.get(id).is_some_and(|p| p.seen == *s));
        }
        true
    }
}

/// Default [`TrackerConfig::max_swarms`].
pub const DEFAULT_MAX_SWARMS: usize = 100_000;
/// Default [`TrackerConfig::max_peers_per_swarm`].
pub const DEFAULT_MAX_PEERS_PER_SWARM: usize = 1000;

/// Swarm store shards (by info hash), each with its own lock.
const SWARM_SHARDS: usize = 16;

struct SwarmShard {
    swarms: HashMap<InfoHash, Swarm>,
    /// When the shard is next swept for swarms whose peers all went silent.
    next_sweep: Instant,
}

/// Default [`TrackerConfig::max_total_peers`]: about 80 MiB of peers.
pub const DEFAULT_MAX_TOTAL_PEERS: usize = 500_000;

/// Decides whether a torrent is tracked ([`TrackerConfig::allow_fn`]).
pub type AllowFn = Arc<dyn Fn(&InfoHash) -> bool + Send + Sync>;

/// Asked about every announce and scrape that comes over HTTP or UDP
/// ([`TrackerConfig::authorize`]): an error refuses it, its text the failure reason.
pub type AuthorizeFn = Arc<dyn Fn(&TrackerAuth) -> Result<(), String> + Send + Sync>;

/// An announce or a scrape, as [`TrackerConfig::authorize`] is asked about it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TrackerAuth {
    /// Where it came from (port 0 through [`TrackerServer::handle_http`], which is given the
    /// address alone).
    pub remote: SocketAddr,
    /// It came over UDP.
    pub udp: bool,
    /// A scrape (else an announce).
    pub scrape: bool,
    /// The torrents: an announce's one, a scrape's.
    pub info_hashes: Vec<InfoHash>,
    /// An announce's peer ID.
    pub peer_id: Option<PeerId>,
    /// An HTTP request's target (path and query); empty over UDP.
    pub url: String,
    /// The URL's `passkey` parameter, else the path segment before its last one (as in
    /// `/0123abcd/announce`), where private trackers put their users' passkeys.
    pub passkey: Option<String>,
}

/// Tracker server settings. [`TrackerServer::set_config`] changes them in place.
#[derive(Clone)]
#[non_exhaustive]
pub struct TrackerConfig {
    /// `interval` handed out.
    pub interval: u32,
    /// Peers not heard from for this long are dropped.
    pub peer_ttl: Duration,
    /// Most peers returned per announce (default 50). A UDP answer is also kept within 1,400
    /// bytes: 230 IPv4 peers or 76 IPv6 ones.
    pub max_peers: usize,
    /// Peers returned to an announce that does not say (`numwant` missing or -1; default 50).
    pub default_num_want: usize,
    /// The `min interval` of HTTP answers (default: none).
    pub min_interval: Option<u32>,
    /// If set, only these torrents are tracked.
    pub allow: Option<Vec<InfoHash>>,
    /// If set, only the torrents it allows are tracked (with [`allow`](Self::allow), both
    /// must). Others' announces are refused (`unregistered torrent`), their scrapes get
    /// nothing.
    pub allow_fn: Option<AllowFn>,
    /// Asked about every announce and scrape over HTTP and UDP before it is served (default:
    /// none): where passkeys are checked.
    pub authorize: Option<AuthorizeFn>,
    /// Peers recorded in all swarms together (default [`DEFAULT_MAX_TOTAL_PEERS`]); a new peer
    /// beyond it still gets peers, as one past [`max_peers_per_swarm`](Self::max_peers_per_swarm).
    pub max_total_peers: usize,
    /// Torrents an HTTP scrape answers about at most (default 64; a UDP scrape is bounded to
    /// 74 by its packet).
    pub max_scrape: usize,
    /// Swarms (torrents) tracked at once; an announce for a new one beyond it gets a failure
    /// reason (`tracker is full`). Empty swarms are dropped. Default 100 000.
    pub max_swarms: usize,
    /// Peers recorded per swarm; a new peer beyond it still gets a peer list but is not
    /// recorded until others leave or expire. Default 1000.
    pub max_peers_per_swarm: usize,
    /// Failed [`authorize`](Self::authorize) attempts from one source address within a
    /// 60-second window before that source is locked out with doubling backoff (1 s up to
    /// 60 s). `0` disables the lockout. Default 5.
    pub max_auth_failures: usize,
}

impl Default for TrackerConfig {
    fn default() -> Self {
        TrackerConfig {
            interval: 1800,
            peer_ttl: Duration::from_secs(3600),
            max_peers: 50,
            default_num_want: 50,
            min_interval: None,
            allow: None,
            allow_fn: None,
            authorize: None,
            max_total_peers: DEFAULT_MAX_TOTAL_PEERS,
            max_scrape: 64,
            max_swarms: DEFAULT_MAX_SWARMS,
            max_peers_per_swarm: DEFAULT_MAX_PEERS_PER_SWARM,
            max_auth_failures: 5,
        }
    }
}

impl fmt::Debug for TrackerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrackerConfig")
            .field("interval", &self.interval)
            .field("min_interval", &self.min_interval)
            .field("peer_ttl", &self.peer_ttl)
            .field("max_peers", &self.max_peers)
            .field("default_num_want", &self.default_num_want)
            .field("allow", &self.allow.as_ref().map(Vec::len))
            .field("allow_fn", &self.allow_fn.is_some())
            .field("authorize", &self.authorize.is_some())
            .field("max_total_peers", &self.max_total_peers)
            .field("max_scrape", &self.max_scrape)
            .field("max_swarms", &self.max_swarms)
            .field("max_peers_per_swarm", &self.max_peers_per_swarm)
            .field("max_auth_failures", &self.max_auth_failures)
            .finish()
    }
}

impl TrackerConfig {
    /// Whether the torrent is tracked.
    fn allows(&self, ih: &InfoHash) -> bool {
        self.allow.as_ref().is_none_or(|a| a.contains(ih))
            && self.allow_fn.as_ref().is_none_or(|f| f(ih))
    }
}

const AUTH_FAIL_WINDOW: Duration = Duration::from_secs(60);
const AUTH_FAIL_BACKOFF: Duration = Duration::from_secs(1);
const AUTH_FAIL_BACKOFF_MAX: Duration = Duration::from_secs(60);
const MAX_AUTH_FAIL_KEYS: usize = 4096;

#[derive(Clone, Copy)]
struct AuthFail {
    failures: u32,
    blocked_until: Option<Instant>,
    last: Instant,
}

impl AuthFail {
    fn blocked(&mut self, now: Instant) -> bool {
        if now.saturating_duration_since(self.last) >= AUTH_FAIL_WINDOW {
            self.failures = 0;
            self.blocked_until = None;
        }
        self.blocked_until.is_some_and(|until| now < until)
    }
}

#[derive(Default)]
struct AuthLimiter {
    sources: HashMap<IpAddr, AuthFail>,
}

impl AuthLimiter {
    fn allowed(&mut self, now: Instant, ip: IpAddr) -> bool {
        !self.sources.get_mut(&ip).is_some_and(|s| s.blocked(now))
    }

    fn note_failure(&mut self, now: Instant, ip: IpAddr, threshold: usize) {
        if !self.sources.contains_key(&ip) && self.sources.len() >= MAX_AUTH_FAIL_KEYS {
            let idle = self
                .sources
                .iter()
                .filter(|(_, s)| s.blocked_until.is_none_or(|until| now >= until))
                .min_by_key(|(_, s)| s.last)
                .map(|(k, _)| *k);
            let victim = idle.or_else(|| {
                self.sources
                    .iter()
                    .min_by_key(|(_, s)| s.last)
                    .map(|(k, _)| *k)
            });
            if let Some(victim) = victim {
                self.sources.remove(&victim);
            }
        }
        let s = self.sources.entry(ip).or_insert(AuthFail {
            failures: 0,
            blocked_until: None,
            last: now,
        });
        if now.saturating_duration_since(s.last) >= AUTH_FAIL_WINDOW {
            s.failures = 0;
            s.blocked_until = None;
        }
        s.failures = s.failures.saturating_add(1);
        s.last = now;
        if s.failures as usize >= threshold {
            let shift = (s.failures as usize - threshold).min(16);
            let delay = AUTH_FAIL_BACKOFF
                .saturating_mul(1u32 << shift)
                .min(AUTH_FAIL_BACKOFF_MAX);
            s.blocked_until = Some(now + delay);
        }
    }

    fn note_success(&mut self, ip: IpAddr) {
        self.sources.remove(&ip);
    }
}

struct ServerInner {
    cfg: RwLock<Arc<TrackerConfig>>,
    shards: Box<[Mutex<SwarmShard>]>,
    /// Swarms in all shards.
    swarm_count: AtomicUsize,
    /// Peers in all swarms.
    peer_count: AtomicUsize,
    /// Failed `authorize` attempts per source address.
    auth_failures: Mutex<AuthLimiter>,
    secret: [u8; 16],
}

impl ServerInner {
    fn cfg(&self) -> Arc<TrackerConfig> {
        self.cfg.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn shard(&self, ih: &InfoHash) -> std::sync::MutexGuard<'_, SwarmShard> {
        let i = usize::from(ih.0[0]) % self.shards.len();
        self.shards[i].lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// A tracker over HTTP and UDP sharing one in-memory store: [`TrackerServer::http`] is a
/// akio-http [`Service`][akio_http::Service] (it answers paths ending in `announce` and
/// `scrape`), [`TrackerServer::udp`] the acceptor of a UDP [`akio::Listener`]. UDP connection
/// IDs are derived from a secret, the minute and the client address, so no state is kept per
/// client. Cheap to clone.
///
/// ```no_run
/// use akio::{Engine, Listener};
/// use akio_bittorrent::tracker::TrackerServer;
/// let t = TrackerServer::new(Default::default());
/// let addr = "127.0.0.1:6969".parse().unwrap();
/// let engine = Engine::builder()
///     .listen(Listener::tcp(addr).serve(akio_http::serve(t.http())))
///     .listen(Listener::udp(addr).serve(t.udp()))
///     .build()
///     .unwrap();
/// engine.run().unwrap();
/// ```
#[derive(Clone)]
pub struct TrackerServer {
    inner: Arc<ServerInner>,
}

impl fmt::Debug for TrackerServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrackerServer").finish_non_exhaustive()
    }
}

/// The akio-http service of a [`TrackerServer`].
#[derive(Clone, Debug)]
pub struct HttpTracker(TrackerServer);

/// The UDP acceptor of a [`TrackerServer`].
#[derive(Clone, Debug)]
pub struct UdpTracker(TrackerServer);

/// Handler of one UDP tracker client.
#[derive(Debug)]
pub struct UdpTrackerConn(TrackerServer);

impl TrackerServer {
    /// A tracker with `cfg`.
    pub fn new(cfg: TrackerConfig) -> TrackerServer {
        let mut secret = [0u8; 16];
        crate::rand_fill(&mut secret);
        TrackerServer {
            inner: Arc::new(ServerInner {
                cfg: RwLock::new(Arc::new(cfg)),
                shards: (0..SWARM_SHARDS)
                    .map(|_| {
                        Mutex::new(SwarmShard {
                            swarms: HashMap::new(),
                            next_sweep: Instant::now(),
                        })
                    })
                    .collect(),
                swarm_count: AtomicUsize::new(0),
                peer_count: AtomicUsize::new(0),
                auth_failures: Mutex::new(AuthLimiter::default()),
                secret,
            }),
        }
    }

    /// The HTTP side.
    pub fn http(&self) -> HttpTracker {
        HttpTracker(self.clone())
    }

    /// The UDP side.
    pub fn udp(&self) -> UdpTracker {
        UdpTracker(self.clone())
    }

    /// Scrape statistics of `info_hash`.
    pub fn stats(&self, info_hash: &InfoHash) -> ScrapeStats {
        self.inner
            .shard(info_hash)
            .swarms
            .get(info_hash)
            .map_or_else(ScrapeStats::default, stats_of)
    }

    /// Swarms tracked now.
    pub fn swarms(&self) -> usize {
        self.inner.swarm_count.load(Ordering::Relaxed)
    }

    /// Peers recorded now, in all swarms.
    pub fn peers(&self) -> usize {
        self.inner.peer_count.load(Ordering::Relaxed)
    }

    /// The settings in force.
    pub fn config(&self) -> TrackerConfig {
        (*self.inner.cfg()).clone()
    }

    /// Changes the settings in place, keeping the swarms: lowered bounds refuse new swarms and
    /// peers until enough leave or expire (nothing recorded is dropped for them), a new
    /// `peer_ttl` applies from the next expiry, and the allow list and hooks to the next
    /// request.
    pub fn set_config(&self, cfg: TrackerConfig) {
        *self.inner.cfg.write().unwrap_or_else(|p| p.into_inner()) = Arc::new(cfg);
    }

    /// Calls `f` with every swarm's info hash and statistics, a shard at a time (its lock is
    /// not held while `f` runs), until `f` returns `false`. Swarms that come or go meanwhile
    /// may be seen or not.
    pub fn range(&self, mut f: impl FnMut(&InfoHash, ScrapeStats) -> bool) {
        for sh in &self.inner.shards {
            let snap: Vec<(InfoHash, ScrapeStats)> = sh
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .swarms
                .iter()
                .map(|(h, s)| (*h, stats_of(s)))
                .collect();
            for (h, st) in snap {
                if !f(&h, st) {
                    return;
                }
            }
        }
    }

    /// Handles an announce from `from`: records the peer and returns the answer.
    pub fn announce(
        &self,
        from: IpAddr,
        req: &AnnounceRequest,
    ) -> Result<AnnounceResponse, TrackerError> {
        let cfg = self.inner.cfg();
        if !cfg.allows(&req.info_hash) {
            return Err(TrackerError::Failure("unregistered torrent".into()));
        }
        let want = if req.num_want < 0 {
            cfg.default_num_want
        } else {
            req.num_want as usize
        };
        self.announce_with(&cfg, from, req, want.min(cfg.max_peers))
    }

    fn announce_with(
        &self,
        cfg: &TrackerConfig,
        from: IpAddr,
        req: &AnnounceRequest,
        want: usize,
    ) -> Result<AnnounceResponse, TrackerError> {
        let now = Instant::now();
        let count = &self.inner.peer_count;
        let ttl = cfg.peer_ttl;
        let mut sh = self.inner.shard(&req.info_hash);
        if now >= sh.next_sweep {
            // Swarms whose peers all went silent are found here, a shard at a time.
            sh.next_sweep = now + ttl.min(Duration::from_secs(60));
            let before = sh.swarms.len();
            sh.swarms.retain(|_, s| {
                s.expire(now, ttl, count);
                !s.peers.is_empty()
            });
            let gone = before - sh.swarms.len();
            self.inner.swarm_count.fetch_sub(gone, Ordering::Relaxed);
        }
        let s = match sh.swarms.entry(req.info_hash) {
            std::collections::hash_map::Entry::Occupied(o) => o.into_mut(),
            std::collections::hash_map::Entry::Vacant(v) => {
                if req.event == Event::Stopped {
                    // Nothing to forget, and no empty swarm to create.
                    return Ok(AnnounceResponse {
                        interval: cfg.interval,
                        min_interval: cfg.min_interval,
                        peers: Vec::new(),
                        seeders: Some(0),
                        leechers: Some(0),
                        warning: None,
                    });
                }
                if self.inner.swarm_count.fetch_add(1, Ordering::Relaxed) >= cfg.max_swarms {
                    self.inner.swarm_count.fetch_sub(1, Ordering::Relaxed);
                    return Err(TrackerError::Failure("tracker is full".into()));
                }
                v.insert(Swarm::default())
            }
        };
        s.expire(now, ttl, count);
        let seeder = req.left == 0;
        // An existing entry belongs to the peer that announced it. The announce key
        // authenticates it across IP changes; with no key (0) only the same source address
        // may update or remove it.
        let owned = |old: &PeerEntry| old.key == req.key && (req.key != 0 || old.addr.ip() == from);
        if req.event == Event::Stopped {
            if s.peers.get(&req.peer_id).is_some_and(owned) {
                s.remove(&req.peer_id, count);
            }
        } else if s.peers.get(&req.peer_id).is_none_or(owned) {
            let was_completed = s.peers.get(&req.peer_id).is_some_and(|p| p.completed);
            let completed = was_completed || req.event == Event::Completed;
            let entry = PeerEntry {
                addr: SocketAddr::new(from, req.port),
                seeder,
                seen: now,
                completed,
                key: req.key,
            };
            let recorded = s.upsert(
                req.peer_id,
                entry,
                cfg.max_peers_per_swarm,
                count,
                cfg.max_total_peers,
            );
            if recorded && req.event == Event::Completed && !was_completed {
                s.downloaded = s.downloaded.saturating_add(1);
            }
        }
        let peers = s
            .peers
            .iter()
            .filter(|(id, p)| **id != req.peer_id && !(seeder && p.seeder))
            .map(|(_, p)| p.addr)
            .take(want)
            .collect();
        let st = stats_of(s);
        let empty = s.peers.is_empty();
        if empty {
            sh.swarms.remove(&req.info_hash);
            self.inner.swarm_count.fetch_sub(1, Ordering::Relaxed);
        }
        Ok(AnnounceResponse {
            interval: cfg.interval,
            min_interval: cfg.min_interval,
            peers,
            seeders: Some(st.complete),
            leechers: Some(st.incomplete),
            warning: None,
        })
    }

    fn conn_id(&self, addr: SocketAddr, minute: u64) -> u64 {
        let mut b = self.inner.secret.to_vec();
        b.extend_from_slice(&minute.to_be_bytes());
        b.extend_from_slice(addr.to_string().as_bytes());
        let h = sha1(&b);
        let mut w = [0u8; 8];
        w.copy_from_slice(&h[..8]);
        u64::from_be_bytes(w)
    }

    fn conn_id_valid(&self, addr: SocketAddr, id: u64) -> bool {
        let m = minute();
        id == self.conn_id(addr, m) || id == self.conn_id(addr, m.wrapping_sub(1))
    }

    /// Asks [`TrackerConfig::authorize`] about a request, applying per-source failure backoff.
    fn authorize(
        &self,
        cfg: &TrackerConfig,
        mut auth: TrackerAuth,
        query: Option<(&str, &str)>,
    ) -> Result<(), String> {
        let Some(f) = &cfg.authorize else {
            return Ok(());
        };
        let ip = auth.remote.ip().to_canonical();
        let now = Instant::now();
        if cfg.max_auth_failures > 0
            && !self
                .inner
                .auth_failures
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .allowed(now, ip)
        {
            return Err("too many failed authorization attempts".to_owned());
        }
        if let Some((path, query)) = query {
            auth.url = if query.is_empty() {
                path.to_owned()
            } else {
                format!("{path}?{query}")
            };
            auth.passkey = passkey_of(path, query);
        }
        let res = f(&auth);
        if cfg.max_auth_failures > 0 {
            let mut lim = self
                .inner
                .auth_failures
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            match &res {
                Ok(()) => lim.note_success(ip),
                Err(_) => lim.note_failure(now, ip, cfg.max_auth_failures),
            }
        }
        res
    }

    /// Answers one UDP datagram from `from`; `None` when it gets no answer: one it cannot
    /// read, or one with a connection ID that is not the client's, which is dropped rather
    /// than answered (the address may be forged).
    pub fn handle_udp(&self, from: SocketAddr, data: &[u8]) -> Option<Vec<u8>> {
        let from = SocketAddr::new(from.ip().to_canonical(), from.port());
        let err = |tid: u32, m: &str| {
            let mut b = udp::ERROR.to_be_bytes().to_vec();
            b.extend_from_slice(&tid.to_be_bytes());
            b.extend_from_slice(m.as_bytes());
            b
        };
        match udp::parse_request(data).ok()? {
            udp::Request::Connect { tid } => {
                let mut b = udp::CONNECT.to_be_bytes().to_vec();
                b.extend_from_slice(&tid.to_be_bytes());
                b.extend_from_slice(&self.conn_id(from, minute()).to_be_bytes());
                Some(b)
            }
            udp::Request::Announce { conn_id, tid, req } => {
                if !self.conn_id_valid(from, conn_id) {
                    return None;
                }
                let cfg = self.inner.cfg();
                let auth = TrackerAuth {
                    remote: from,
                    udp: true,
                    scrape: false,
                    info_hashes: vec![req.info_hash],
                    peer_id: Some(req.peer_id),
                    url: String::new(),
                    passkey: None,
                };
                if let Err(e) = self.authorize(&cfg, auth, None) {
                    return Some(err(tid, &e));
                }
                if !cfg.allows(&req.info_hash) {
                    return Some(err(tid, "unregistered torrent"));
                }
                // Within 1,400 bytes: 20 of header, 6 or 18 a peer.
                let room = if from.ip().to_canonical().is_ipv6() {
                    (UDP_REPLY_MAX - 20) / 18
                } else {
                    (UDP_REPLY_MAX - 20) / 6
                };
                let want = if req.num_want < 0 {
                    cfg.default_num_want
                } else {
                    req.num_want as usize
                };
                match self.announce_with(&cfg, from.ip(), &req, want.min(cfg.max_peers).min(room)) {
                    Ok(r) => {
                        let mut b = udp::ANNOUNCE.to_be_bytes().to_vec();
                        b.extend_from_slice(&tid.to_be_bytes());
                        b.extend_from_slice(&r.interval.to_be_bytes());
                        b.extend_from_slice(&r.leechers.unwrap_or(0).to_be_bytes());
                        b.extend_from_slice(&r.seeders.unwrap_or(0).to_be_bytes());
                        b.extend_from_slice(&compact_peers(&r.peers, from.is_ipv6()));
                        b.truncate(UDP_REPLY_MAX);
                        Some(b)
                    }
                    Err(e) => Some(err(tid, &failure_reason(&e))),
                }
            }
            udp::Request::Scrape {
                conn_id,
                tid,
                hashes,
            } => {
                if !self.conn_id_valid(from, conn_id) {
                    return None;
                }
                let cfg = self.inner.cfg();
                let auth = TrackerAuth {
                    remote: from,
                    udp: true,
                    scrape: true,
                    info_hashes: hashes.clone(),
                    peer_id: None,
                    url: String::new(),
                    passkey: None,
                };
                if let Err(e) = self.authorize(&cfg, auth, None) {
                    return Some(err(tid, &e));
                }
                let mut b = udp::SCRAPE.to_be_bytes().to_vec();
                b.extend_from_slice(&tid.to_be_bytes());
                for h in hashes {
                    let s = if cfg.allows(&h) {
                        self.stats(&h)
                    } else {
                        ScrapeStats::default()
                    };
                    b.extend_from_slice(&s.complete.to_be_bytes());
                    b.extend_from_slice(&s.downloaded.to_be_bytes());
                    b.extend_from_slice(&s.incomplete.to_be_bytes());
                }
                Some(b)
            }
        }
    }

    /// Answers an HTTP request target (`/announce?...` or `/scrape?...`) from `from`:
    /// the status and bencoded body. [`TrackerConfig::authorize`] sees port 0 as the remote's
    /// port; the service ([`http`](Self::http)) gives it the whole address.
    pub fn handle_http(&self, from: IpAddr, target: &str) -> (u16, Vec<u8>) {
        self.serve_http(SocketAddr::new(from, 0), target)
    }

    fn serve_http(&self, remote: SocketAddr, target: &str) -> (u16, Vec<u8>) {
        let remote = SocketAddr::new(remote.ip().to_canonical(), remote.port());
        let failure = |m: &str| {
            (
                200,
                bencode::encode(&Value::dict().with("failure reason", m)),
            )
        };
        let from = remote.ip();
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let last = path.rsplit('/').next().unwrap_or("");
        let cfg = self.inner.cfg();
        if last.starts_with("announce") {
            let (req, compact) = match http::parse_announce_strict(query) {
                Ok(r) => r,
                Err(e) => return failure(e),
            };
            let auth = TrackerAuth {
                remote,
                udp: false,
                scrape: false,
                info_hashes: vec![req.info_hash],
                peer_id: Some(req.peer_id),
                url: String::new(),
                passkey: None,
            };
            if let Err(e) = self.authorize(&cfg, auth, Some((path, query))) {
                return failure(&e);
            }
            if !cfg.allows(&req.info_hash) {
                return failure("unregistered torrent");
            }
            let want = if req.num_want < 0 {
                cfg.default_num_want
            } else {
                req.num_want as usize
            };
            match self.announce_with(&cfg, from, &req, want.min(cfg.max_peers)) {
                Ok(r) => {
                    let mut d = Value::dict()
                        .with("interval", i64::from(r.interval))
                        .with("complete", i64::from(r.seeders.unwrap_or(0)))
                        .with("incomplete", i64::from(r.leechers.unwrap_or(0)));
                    if let Some(m) = r.min_interval {
                        d.insert("min interval", i64::from(m));
                    }
                    d.insert(
                        "external ip",
                        match from {
                            IpAddr::V4(a) => a.octets().to_vec(),
                            IpAddr::V6(a) => a.octets().to_vec(),
                        },
                    );
                    if compact {
                        d.insert("peers", compact_peers(&r.peers, false));
                        let p6 = compact_peers(&r.peers, true);
                        if !p6.is_empty() {
                            d.insert("peers6", p6);
                        }
                    } else {
                        d.insert(
                            "peers",
                            r.peers
                                .iter()
                                .map(|p| {
                                    Value::dict()
                                        .with("ip", p.ip().to_canonical().to_string())
                                        .with("port", i64::from(p.port()))
                                })
                                .collect::<Vec<_>>(),
                        );
                    }
                    (200, bencode::encode(&d))
                }
                Err(e) => failure(&failure_reason(&e)),
            }
        } else if last.starts_with("scrape") {
            let mut hashes = Vec::new();
            for kv in query.split('&') {
                if let Some(v) = kv.strip_prefix("info_hash=") {
                    let Some(raw) = unpercent(v) else {
                        return failure("invalid query string");
                    };
                    if let Ok(h) = <[u8; 20]>::try_from(raw.as_slice()) {
                        if hashes.len() < cfg.max_scrape && !hashes.contains(&InfoHash(h)) {
                            hashes.push(InfoHash(h));
                        }
                    }
                }
            }
            let auth = TrackerAuth {
                remote,
                udp: false,
                scrape: true,
                info_hashes: hashes.clone(),
                peer_id: None,
                url: String::new(),
                passkey: None,
            };
            if let Err(e) = self.authorize(&cfg, auth, Some((path, query))) {
                return failure(&e);
            }
            let mut files = Value::dict();
            for h in hashes.into_iter().filter(|h| cfg.allows(h)) {
                let s = self.stats(&h);
                if let Value::Dict(d) = &mut files {
                    d.insert(
                        h.0.to_vec(),
                        Value::dict()
                            .with("complete", i64::from(s.complete))
                            .with("downloaded", i64::from(s.downloaded))
                            .with("incomplete", i64::from(s.incomplete)),
                    );
                }
            }
            (200, bencode::encode(&Value::dict().with("files", files)))
        } else {
            (404, b"not found".to_vec())
        }
    }
}

/// A UDP tracker answer's bound, clear of fragmentation on common paths.
const UDP_REPLY_MAX: usize = 1400;

/// The text a client is given for a refusal.
fn failure_reason(e: &TrackerError) -> String {
    match e {
        TrackerError::Failure(m) => m.clone(),
        e => e.to_string(),
    }
}

/// A request's passkey: its `passkey` parameter, else the path segment before the last.
fn passkey_of(path: &str, query: &str) -> Option<String> {
    for kv in query.split('&') {
        if let Some(v) = kv.strip_prefix("passkey=") {
            return unpercent(v).map(|b| String::from_utf8_lossy(&b).into_owned());
        }
    }
    let mut segs = path.trim_end_matches('/').rsplit('/');
    segs.next()?;
    segs.next().filter(|s| !s.is_empty()).map(str::to_owned)
}

fn stats_of(s: &Swarm) -> ScrapeStats {
    ScrapeStats {
        complete: s.seeders,
        downloaded: s.downloaded,
        incomplete: s.peers.len() as u32 - s.seeders,
    }
}

fn minute() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 60)
}

impl akio_http::Service for HttpTracker {
    fn call(&self, ctx: &mut akio_http::Context) {
        let (status, body) = self.0.serve_http(ctx.peer(), &ctx.req().target);
        ctx.bytes(status, "text/plain", body);
    }
}

impl Acceptor for UdpTracker {
    type Handler = UdpTrackerConn;
    fn on_open(&self, _c: &Conn<UdpTrackerConn>) -> UdpTrackerConn {
        UdpTrackerConn(self.0.clone())
    }
}

impl Handler for UdpTrackerConn {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        if let Some(r) = self.0.handle_udp(c.peer_addr(), data) {
            let _ = c.send(&r);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_codec() {
        let req = AnnounceRequest::new(InfoHash([0xAB; 20]), *b"-ON0100-abcdefghijkl", 6881, 100);
        let url = http::announce_url("http://t:1/announce", &req);
        assert!(url.contains("info_hash=%AB%AB"));
        assert!(url.contains("event=started"));
        let q = url.split_once('?').unwrap().1;
        let (back, compact) = http::parse_announce_query(q).unwrap();
        assert!(compact);
        assert_eq!(back.info_hash, req.info_hash);
        assert_eq!(back.peer_id, req.peer_id);
        assert_eq!(back.left, 100);
        assert_eq!(
            http::scrape_url("http://t/x/announce.php?k=1", &[InfoHash([1; 20])]).unwrap(),
            format!("http://t/x/scrape.php?k=1&info_hash={}", "%01".repeat(20))
        );
        assert!(http::scrape_url("http://t/a", &[]).is_none());
        let body =
            b"d8:completei1e10:incompletei2e8:intervali60e5:peers6:\x7f\x00\x00\x01\x1a\xe1e";
        let r = http::parse_announce(body).unwrap();
        assert_eq!(r.interval, 60);
        assert_eq!(r.peers, vec!["127.0.0.1:6881".parse().unwrap()]);
        assert_eq!(
            http::parse_announce(b"d14:failure reason4:nopee").unwrap_err(),
            TrackerError::Failure("nope".into())
        );
        assert!(http::parse_announce(b"d14:failure").is_err());
    }

    fn announce_as(
        s: &TrackerServer,
        ih: u8,
        peer: u8,
        ev: Event,
    ) -> Result<AnnounceResponse, TrackerError> {
        let mut r = AnnounceRequest::new(InfoHash([ih; 20]), [peer; 20], 6881, 1);
        r.event = ev;
        s.announce("10.0.0.1".parse().unwrap(), &r)
    }

    /// Swarms are capped (just under, at, over), dropped when their last peer leaves, and a
    /// `stopped` for an unknown torrent creates nothing.
    #[test]
    fn swarm_cap_and_eviction() {
        let s = TrackerServer::new(TrackerConfig {
            max_swarms: 3,
            ..Default::default()
        });
        for ih in 1..=3 {
            assert!(announce_as(&s, ih, 1, Event::Started).is_ok());
        }
        assert_eq!(s.swarms(), 3);
        assert_eq!(
            announce_as(&s, 4, 1, Event::Started).unwrap_err(),
            TrackerError::Failure("tracker is full".into())
        );
        // Known swarms still work at the cap.
        assert!(announce_as(&s, 2, 9, Event::None).is_ok());
        // Stopped for an unknown torrent: no swarm.
        assert!(announce_as(&s, 5, 1, Event::Stopped).is_ok());
        assert_eq!(s.swarms(), 3);
        // The last peer of swarm 1 leaves: the swarm goes, making room.
        assert!(announce_as(&s, 1, 1, Event::Stopped).is_ok());
        assert_eq!(s.swarms(), 2);
        assert!(announce_as(&s, 4, 1, Event::Started).is_ok());
        assert_eq!(s.swarms(), 3);
    }

    /// Peers per swarm are capped: a new peer past it gets peers but is not recorded; known
    /// peers keep re-announcing; one leaving makes room.
    #[test]
    fn peers_per_swarm_cap() {
        let s = TrackerServer::new(TrackerConfig {
            max_peers_per_swarm: 4,
            ..Default::default()
        });
        let ih = InfoHash([7; 20]);
        for p in 1..=4 {
            announce_as(&s, 7, p, Event::Started).unwrap();
        }
        assert_eq!(s.stats(&ih).incomplete, 4);
        let r = announce_as(&s, 7, 5, Event::Started).unwrap();
        assert_eq!(r.peers.len(), 4, "the newcomer still gets peers");
        assert_eq!(s.stats(&ih).incomplete, 4, "but is not recorded");
        // Re-announces do not count as new, and switching to seeder updates the counts.
        let mut r = AnnounceRequest::new(ih, [2; 20], 6881, 0);
        r.event = Event::Completed;
        s.announce("10.0.0.1".parse().unwrap(), &r).unwrap();
        let st = s.stats(&ih);
        assert_eq!((st.complete, st.incomplete, st.downloaded), (1, 3, 1));
        announce_as(&s, 7, 3, Event::Stopped).unwrap();
        announce_as(&s, 7, 5, Event::None).unwrap();
        assert_eq!(s.stats(&ih).incomplete, 3);
        assert_eq!(s.stats(&ih).complete, 1);
    }

    /// Peers expire after `peer_ttl` without a scan per announce, and swarms whose peers all
    /// went silent are swept away.
    #[test]
    fn expiry_without_scans() {
        let s = TrackerServer::new(TrackerConfig {
            peer_ttl: Duration::from_millis(200),
            ..Default::default()
        });
        let ih = InfoHash([8; 20]);
        announce_as(&s, 8, 1, Event::Started).unwrap();
        announce_as(&s, 8, 2, Event::Started).unwrap();
        // Peer 1 keeps announcing; its stale order entries must not expire it.
        for _ in 0..4 {
            std::thread::sleep(Duration::from_millis(80));
            announce_as(&s, 8, 1, Event::None).unwrap();
        }
        let st = s.stats(&ih);
        assert_eq!(st.incomplete, 1, "peer 2 expired, peer 1 stayed");
        // Another swarm (same shard: same first byte) whose only peer goes silent is dropped
        // by the shard sweep.
        let mut other = [8u8; 20];
        other[19] = 1;
        let mut r = AnnounceRequest::new(InfoHash(other), [3; 20], 6881, 1);
        r.event = Event::Started;
        s.announce("10.0.0.1".parse().unwrap(), &r).unwrap();
        assert_eq!(s.swarms(), 2);
        std::thread::sleep(Duration::from_millis(300));
        announce_as(&s, 8, 1, Event::None).unwrap();
        assert_eq!(s.swarms(), 1);
        // Many re-announces keep the order queue bounded.
        for _ in 0..1000 {
            announce_as(&s, 8, 1, Event::None).unwrap();
        }
        let sh = s.inner.shard(&ih);
        assert!(sh.swarms[&ih].order.len() <= 2 * sh.swarms[&ih].peers.len() + 65);
    }

    #[test]
    fn server_both_protocols() {
        let s = TrackerServer::new(TrackerConfig::default());
        let ih = InfoHash([7; 20]);
        let a: SocketAddr = "10.0.0.1:5000".parse().unwrap();
        // HTTP: a seeder, then a leecher sees it.
        let mut seed = AnnounceRequest::new(ih, [1; 20], 6881, 0);
        seed.event = Event::Started;
        let target = http::announce_url("/announce", &seed);
        let (st, body) = s.handle_http(a.ip(), &target);
        assert_eq!(st, 200);
        assert!(http::parse_announce(&body).unwrap().peers.is_empty());
        // UDP: connect, then announce as a leecher.
        let r = s.handle_udp(a, &udp::connect_request(9)).unwrap();
        let udp::Reply::Connect { tid: 9, conn_id } = udp::parse_reply(&r, false).unwrap() else {
            panic!()
        };
        let leech = AnnounceRequest::new(ih, [2; 20], 7000, 10);
        let r = s
            .handle_udp(a, &udp::announce_request(conn_id, 10, &leech))
            .unwrap();
        let udp::Reply::Announce { tid: 10, resp } = udp::parse_reply(&r, false).unwrap() else {
            panic!()
        };
        assert_eq!(resp.peers, vec!["10.0.0.1:6881".parse().unwrap()]);
        assert_eq!((resp.seeders, resp.leechers), (Some(1), Some(1)));
        // A bad connection ID is dropped, not answered (the address may be forged).
        assert!(
            s.handle_udp(a, &udp::announce_request(conn_id ^ 1, 11, &leech))
                .is_none()
        );
        // Scrape, both ways.
        let r = s
            .handle_udp(a, &udp::scrape_request(conn_id, 12, &[ih]))
            .unwrap();
        let udp::Reply::Scrape { stats, .. } = udp::parse_reply(&r, false).unwrap() else {
            panic!()
        };
        assert_eq!(stats[0].complete, 1);
        let (_, body) = s.handle_http(a.ip(), &http::scrape_url("/announce", &[ih]).unwrap());
        assert_eq!(http::parse_scrape(&body).unwrap()[&ih].incomplete, 1);
    }

    fn bdict(b: &[u8]) -> Value {
        bencode::decode(b).unwrap()
    }

    /// Every swarm's peers together are bounded; bounds and the TTL change in place, keeping
    /// the swarms; swarms are walked and peers counted.
    #[test]
    fn total_peers_set_config_range() {
        let s = TrackerServer::new(TrackerConfig {
            max_total_peers: 3,
            ..Default::default()
        });
        announce_as(&s, 1, 1, Event::Started).unwrap();
        announce_as(&s, 1, 2, Event::Started).unwrap();
        announce_as(&s, 2, 3, Event::Started).unwrap();
        assert_eq!(s.peers(), 3);
        // Past the bound a newcomer still gets peers, unrecorded.
        let r = announce_as(&s, 1, 4, Event::Started).unwrap();
        assert_eq!(r.peers.len(), 2);
        assert_eq!(s.peers(), 3);
        // Raised in place: recorded now, the swarms kept.
        let mut c = s.config();
        c.max_total_peers = 10;
        c.interval = 77;
        s.set_config(c);
        assert_eq!(announce_as(&s, 1, 4, Event::None).unwrap().interval, 77);
        assert_eq!(s.peers(), 4);
        assert_eq!(s.swarms(), 2);
        // Leaving counts down.
        announce_as(&s, 2, 3, Event::Stopped).unwrap();
        assert_eq!(s.peers(), 3);
        let mut seen = Vec::new();
        s.range(|h, st| {
            seen.push((*h, st.incomplete));
            true
        });
        assert_eq!(seen, vec![(InfoHash([1; 20]), 3)]);
        // `range` stops when told to.
        announce_as(&s, 3, 1, Event::Started).unwrap();
        let mut n = 0;
        s.range(|_, _| {
            n += 1;
            false
        });
        assert_eq!(n, 1);
        // Expiry counts down too, with a TTL lowered in place.
        let mut c = s.config();
        c.peer_ttl = Duration::from_millis(1);
        s.set_config(c);
        std::thread::sleep(Duration::from_millis(5));
        announce_as(&s, 1, 9, Event::Started).unwrap();
        assert_eq!(s.stats(&InfoHash([1; 20])).incomplete, 1);
    }

    /// HTTP answers as fib's: compact unless `compact=0`, a missing `left` a leecher, the
    /// default number of peers, `min interval`, `external ip`, and fib's failure reasons.
    #[test]
    fn http_answers_like_fib() {
        let s = TrackerServer::new(TrackerConfig {
            min_interval: Some(60),
            default_num_want: 2,
            ..Default::default()
        });
        let from: IpAddr = "10.0.0.9".parse().unwrap();
        let ih = "%07".repeat(20);
        for p in 1..=4u8 {
            let mut r = AnnounceRequest::new(InfoHash([7; 20]), [p; 20], 6000 + u16::from(p), 0);
            r.event = Event::Started;
            s.announce(from, &r).unwrap();
        }
        // No left, no compact, no numwant: a compact answer of 2 peers, the client a leecher.
        let q = format!(
            "/announce?info_hash={ih}&peer_id={}&port=7000",
            "%09".repeat(20)
        );
        let (st, body) = s.handle_http(from, &q);
        assert_eq!(st, 200);
        let d = bdict(&body);
        assert_eq!(d.int("min interval"), Some(60));
        assert_eq!(d.bytes_at("external ip"), Some(&[10, 0, 0, 9][..]));
        assert_eq!(d.bytes_at("peers").map(<[u8]>::len), Some(12));
        assert_eq!(s.stats(&InfoHash([7; 20])).incomplete, 1);
        let (_, body) = s.handle_http(from, &format!("{q}&compact=0&numwant=1"));
        assert!(
            bdict(&body)
                .get("peers")
                .is_some_and(|p| p.as_list().is_some_and(|l| l.len() == 1))
        );
        for (bad, why) in [
            (
                format!(
                    "/announce?info_hash=%01&peer_id={}&port=1",
                    "%09".repeat(20)
                ),
                "invalid info_hash",
            ),
            (
                format!("/announce?info_hash={ih}&port=1"),
                "invalid peer_id",
            ),
            (
                format!(
                    "/announce?info_hash={ih}&peer_id={}&port=x",
                    "%09".repeat(20)
                ),
                "invalid port",
            ),
            (format!("{q}&left=x"), "invalid number"),
            (format!("{q}&event=nope"), "invalid event"),
        ] {
            let (_, body) = s.handle_http(from, &bad);
            assert_eq!(
                bdict(&body).bytes_at("failure reason"),
                Some(why.as_bytes()),
                "{bad}"
            );
        }
    }

    /// Torrents allowed by a function; requests authorized with their passkey, over both
    /// protocols; a UDP answer within 1,400 bytes.
    #[test]
    fn allow_fn_authorize_and_udp_size() {
        let s = TrackerServer::new(TrackerConfig {
            allow_fn: Some(Arc::new(|h: &InfoHash| h.0[0] != 6)),
            authorize: Some(Arc::new(|a: &TrackerAuth| {
                if a.udp || a.passkey.as_deref() == Some("k1") {
                    Ok(())
                } else {
                    Err(format!("bad passkey {:?}", a.passkey))
                }
            })),
            max_peers: 1000,
            ..Default::default()
        });
        let from: IpAddr = "10.0.0.1".parse().unwrap();
        let q = |ih: u8, pre: &str| {
            format!(
                "{pre}/announce?info_hash={}&peer_id={}&port=7000",
                format!("%{ih:02X}").repeat(20),
                "%09".repeat(20)
            )
        };
        let reason = |t: String| {
            let (_, b) = s.handle_http(from, &t);
            bdict(&b).bytes_at("failure reason").map(<[u8]>::to_vec)
        };
        assert_eq!(reason(q(6, "/k1")), Some(b"unregistered torrent".to_vec()));
        assert_eq!(
            reason(q(5, "/k2")),
            Some(b"bad passkey Some(\"k2\")".to_vec())
        );
        assert_eq!(reason(q(5, "/k1")), None);
        assert_eq!(reason(format!("{}&passkey=k1", q(5, ""))), None);
        // A scrape of a torrent not allowed gets nothing.
        let (_, b) = s.handle_http(from, &format!("/k1/scrape?info_hash={}", "%06".repeat(20)));
        assert!(
            bdict(&b)
                .get("files")
                .is_some_and(|f| f.as_dict().is_some_and(|d| d.is_empty()))
        );
        // UDP: 300 peers in the swarm, an answer of at most 1,400 bytes (230 IPv4 peers).
        for p in 0..300u16 {
            let mut id = [0u8; 20];
            id[..2].copy_from_slice(&p.to_be_bytes());
            let r = AnnounceRequest::new(InfoHash([5; 20]), id, 1000 + p, 1);
            s.announce(from, &r).unwrap();
        }
        let a: SocketAddr = "10.0.0.2:5000".parse().unwrap();
        let r = s.handle_udp(a, &udp::connect_request(1)).unwrap();
        let udp::Reply::Connect { conn_id, .. } = udp::parse_reply(&r, false).unwrap() else {
            panic!()
        };
        let mut req = AnnounceRequest::new(InfoHash([5; 20]), [0xEE; 20], 9, 1);
        req.num_want = -1;
        let r = s
            .handle_udp(a, &udp::announce_request(conn_id, 2, &req))
            .unwrap();
        assert!(r.len() <= 1400, "{}", r.len());
        let udp::Reply::Announce { resp, .. } = udp::parse_reply(&r, false).unwrap() else {
            panic!()
        };
        assert_eq!(resp.peers.len(), 50, "the default number");
        req.num_want = 1000;
        let r = s
            .handle_udp(a, &udp::announce_request(conn_id, 3, &req))
            .unwrap();
        assert_eq!(r.len(), 20 + 230 * 6);
    }

    /// A peer's repeated or replayed `completed` announce counts once, even across other
    /// announces from the same peer; another peer completing counts again.
    #[test]
    fn completed_is_counted_once_per_peer() {
        let s = TrackerServer::new(TrackerConfig::default());
        let ih = InfoHash([9; 20]);
        let from: IpAddr = "10.0.0.1".parse().unwrap();
        let mut r = AnnounceRequest::new(ih, [1; 20], 6881, 0);
        r.event = Event::Completed;
        for _ in 0..5 {
            s.announce(from, &r).unwrap();
        }
        assert_eq!(s.stats(&ih).downloaded, 1);
        r.event = Event::None;
        s.announce(from, &r).unwrap();
        r.event = Event::Completed;
        s.announce(from, &r).unwrap();
        assert_eq!(s.stats(&ih).downloaded, 1);
        let mut other = AnnounceRequest::new(ih, [2; 20], 6882, 0);
        other.event = Event::Completed;
        s.announce(from, &other).unwrap();
        s.announce(from, &other).unwrap();
        assert_eq!(s.stats(&ih).downloaded, 2);
    }

    /// Denials from the allow list and from the authorize hook are ordered authorize-first and
    /// the hook sees the same canonical IPv4 address the peer is recorded under.
    #[test]
    fn authorize_before_allow_and_canonical_remote() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let captured = seen.clone();
        let s = TrackerServer::new(TrackerConfig {
            allow_fn: Some(Arc::new(|_| false)),
            authorize: Some(Arc::new(move |a: &TrackerAuth| {
                captured.lock().unwrap().push(a.remote);
                Err("denied".into())
            })),
            ..Default::default()
        });
        let q = format!(
            "/announce?info_hash={}&peer_id={}&port=7000",
            "%0B".repeat(20),
            "%09".repeat(20)
        );
        let from: SocketAddr = "[::ffff:10.0.0.1]:5000".parse().unwrap();
        let want: SocketAddr = "10.0.0.1:5000".parse().unwrap();
        let (_, b) = s.serve_http(from, &q);
        assert_eq!(
            bdict(&b).bytes_at("failure reason"),
            Some(b"denied".as_slice())
        );
        assert_eq!(seen.lock().unwrap().as_slice(), &[want]);
        let r = s.handle_udp(from, &udp::connect_request(1)).unwrap();
        let udp::Reply::Connect { conn_id, .. } = udp::parse_reply(&r, false).unwrap() else {
            panic!()
        };
        let req = AnnounceRequest::new(InfoHash([0x0b; 20]), [9; 20], 7000, 1);
        let r = s
            .handle_udp(from, &udp::announce_request(conn_id, 2, &req))
            .unwrap();
        assert!(r.ends_with(b"denied"), "{:?}", String::from_utf8_lossy(&r));
        assert_eq!(seen.lock().unwrap().as_slice(), &[want, want]);
    }

    /// A peer_id cannot be overwritten or removed without its announce key (or, for a keyless
    /// announce, the same source address).
    #[test]
    fn peer_id_updates_and_stops_need_the_announce_key() {
        let s = TrackerServer::new(TrackerConfig::default());
        let ih = InfoHash([3; 20]);
        let victim_ip: IpAddr = "10.0.0.1".parse().unwrap();
        let attacker_ip: IpAddr = "10.0.0.2".parse().unwrap();
        let watcher_ip: IpAddr = "10.0.0.3".parse().unwrap();
        let mut victim = AnnounceRequest::new(ih, [1; 20], 6881, 1);
        victim.key = 0x1122_3344;
        victim.event = Event::Started;
        s.announce(victim_ip, &victim).unwrap();
        let mut spoof = AnnounceRequest::new(ih, [1; 20], 7000, 1);
        spoof.key = 0x5566_7788;
        spoof.event = Event::None;
        s.announce(attacker_ip, &spoof).unwrap();
        let mut watcher = AnnounceRequest::new(ih, [9; 20], 7001, 1);
        watcher.event = Event::Started;
        let peers = s.announce(watcher_ip, &watcher).unwrap().peers;
        assert!(
            peers.contains(&"10.0.0.1:6881".parse().unwrap()),
            "{peers:?}"
        );
        assert!(!peers.contains(&"10.0.0.2:7000".parse().unwrap()));
        // The attacker cannot stop the victim either.
        spoof.event = Event::Stopped;
        s.announce(attacker_ip, &spoof).unwrap();
        let mut stopped = victim;
        stopped.event = Event::Stopped;
        s.announce(victim_ip, &stopped).unwrap();
        assert_eq!(s.stats(&ih).incomplete, 1, "the watcher is left");
    }

    #[test]
    fn authorize_failures_are_rate_limited_per_source() {
        let calls = Arc::new(AtomicUsize::new(0));
        let hook_calls = calls.clone();
        let s = TrackerServer::new(TrackerConfig {
            max_auth_failures: 3,
            authorize: Some(Arc::new(move |a: &TrackerAuth| {
                hook_calls.fetch_add(1, Ordering::Relaxed);
                if a.passkey.as_deref() == Some("good") {
                    Ok(())
                } else {
                    Err("bad passkey".into())
                }
            })),
            ..Default::default()
        });
        let bad_q = format!(
            "/announce?info_hash={}&peer_id={}&port=7000&passkey=wrong",
            "%0B".repeat(20),
            "%09".repeat(20)
        );
        let good_q = format!(
            "/announce?info_hash={}&peer_id={}&port=7000&passkey=good",
            "%0B".repeat(20),
            "%09".repeat(20)
        );
        let attacker: IpAddr = "10.0.0.10".parse().unwrap();
        let other: IpAddr = "10.0.0.11".parse().unwrap();
        for _ in 0..3 {
            let (_, b) = s.handle_http(attacker, &bad_q);
            assert_eq!(
                bdict(&b).bytes_at("failure reason"),
                Some(b"bad passkey".as_slice())
            );
        }
        assert_eq!(calls.load(Ordering::Relaxed), 3);
        // Fourth attempt (even with a valid passkey) is refused before reaching the hook.
        let (_, b) = s.handle_http(attacker, &good_q);
        assert_eq!(
            bdict(&b).bytes_at("failure reason"),
            Some(b"too many failed authorization attempts".as_slice())
        );
        assert_eq!(calls.load(Ordering::Relaxed), 3);
        // Another source IP is unaffected and succeeds.
        let (_, b) = s.handle_http(other, &good_q);
        assert!(bdict(&b).bytes_at("failure reason").is_none());
        assert_eq!(calls.load(Ordering::Relaxed), 4);
        // Direct limiter check: doubling backoff and reset on success.
        let mut lim = AuthLimiter::default();
        let t0 = Instant::now();
        for _ in 0..3 {
            lim.note_failure(t0, attacker, 3);
        }
        assert!(!lim.allowed(t0, attacker));
        let t1 = t0 + AUTH_FAIL_BACKOFF;
        assert!(lim.allowed(t1, attacker));
        lim.note_failure(t1, attacker, 3);
        assert!(!lim.allowed(t1 + AUTH_FAIL_BACKOFF, attacker));
        assert!(lim.allowed(t1 + AUTH_FAIL_BACKOFF * 2, attacker));
        lim.note_success(attacker);
        assert!(lim.allowed(t1, attacker));
        // max_auth_failures == 0 disables the lockout.
        let mut cfg = s.config();
        cfg.max_auth_failures = 0;
        s.set_config(cfg);
        let (_, b) = s.handle_http(attacker, &good_q);
        assert!(bdict(&b).bytes_at("failure reason").is_none());
    }
}
