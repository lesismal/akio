//! Shared helpers of the M15-T44 media benchmark examples (`media-roles-server`,
//! `media-roles-bench` and the feat/cur variants). Only API present before the batch is used
//! here, so the same file builds in base, feat and cur.

#![allow(dead_code)]

use std::{
    collections::HashMap,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use akio_media::{
    Codec, Hub, Packet, PeerInfo, Publisher, Track, Tracks,
    av::MILLISECOND,
    flv::{Decoder, Demuxer, Event},
    whip::{Answer, OfferInfo, WebRtcEngine, WebRtcSession, WhipError},
};

/// The sample H.264 + AAC stream (the `h264_aac.flv` fixture): its tracks and media packets.
pub(crate) fn h264_aac() -> (Tracks, Vec<Packet>) {
    let flv = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/h264_aac.flv"
    ))
    .unwrap();
    let mut dec = Decoder::new();
    let (mut tracks, mut pkts) = (None, Vec::new());
    for t in Demuxer::new().feed(&flv).unwrap() {
        for e in dec.write(t.tag_type, t.ts, &t.body) {
            match e {
                Event::Tracks(t) => tracks = Some(t),
                Event::Packet(p) => pkts.push(p),
                _ => {}
            }
        }
    }
    (tracks.unwrap(), pkts)
}

/// An Opus track for the WHEP/WHIP mock media engine.
pub(crate) fn opus_tracks() -> Tracks {
    Arc::from(vec![Track::new(Codec::Opus, vec![])])
}

/// How a [`Producer`] writes its packets.
#[derive(Clone, Copy)]
pub(crate) enum Pace {
    /// No sleep: the source is as fast as the consumer takes it.
    Unpaced,
    /// Packet timestamps in real time (for the HLS/RTSP internal publisher).
    RealTime,
    /// A fixed number of (media) packets a second.
    PerSecond(u32),
}

/// Publishes the sample in a loop on `path` until dropped (the stream is live while it lives).
pub(crate) struct Producer {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Producer {
    pub(crate) fn spawn(hub: Hub, path: &str, pace: Pace) -> Producer {
        let (tracks, pkts) = h264_aac();
        let publisher = hub.publish(path, tracks, PeerInfo::default()).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let handle = thread::spawn(move || {
            let first = pkts.iter().map(|p| p.dts).min().unwrap();
            let last = pkts.iter().map(|p| p.dts).max().unwrap();
            let span = last - first + 40 * MILLISECOND;
            let t0 = Instant::now();
            let mut round = 0i64;
            let mut n = 0u64;
            'outer: while !s.load(Ordering::Acquire) {
                for pkt in &pkts {
                    if s.load(Ordering::Acquire) {
                        break 'outer;
                    }
                    match pace {
                        Pace::Unpaced => {}
                        Pace::PerSecond(rate) if rate > 0 => {
                            let target = Duration::from_secs_f64(n as f64 / f64::from(rate));
                            let wait = target.saturating_sub(t0.elapsed());
                            if !wait.is_zero() {
                                thread::sleep(wait);
                            }
                        }
                        Pace::PerSecond(_) => {}
                        Pace::RealTime => {
                            let at = pkt.dts - first + round * span;
                            let wait =
                                Duration::from_nanos(at.max(0) as u64).saturating_sub(t0.elapsed());
                            if !wait.is_zero() {
                                thread::sleep(wait);
                            }
                        }
                    }
                    let mut q = pkt.clone();
                    q.dts += round * span;
                    q.pts += round * span;
                    publisher.write(q);
                    n += 1;
                }
                round += 1;
            }
        });
        Producer {
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for Producer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Publishes an Opus stream that just stays live (the WHEP/WHIP offers need a publisher).
pub(crate) struct Holder {
    _publisher: Publisher,
}

pub(crate) fn hold_opus(hub: &Hub, path: &str) -> Holder {
    Holder {
        _publisher: hub
            .publish(path, opus_tracks(), PeerInfo::default())
            .unwrap(),
    }
}

/// The `packets_in` of every stream whose path starts with `prefix`.
pub(crate) fn sum_packets(hub: &Hub, prefix: &str) -> u64 {
    hub.streams()
        .iter()
        .filter(|s| s.path.starts_with(prefix))
        .map(|s| s.packets_in)
        .sum()
}

/// utime + stime of another process (all its threads), in clock ticks.
pub(crate) fn proc_ticks(pid: u32) -> u64 {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    ticks_of(&s)
}

/// utime + stime of every thread of this process, in clock ticks.
pub(crate) fn self_ticks() -> u64 {
    let mut sum = 0u64;
    if let Ok(tasks) = std::fs::read_dir("/proc/self/task") {
        for t in tasks.flatten() {
            let s = std::fs::read_to_string(t.path().join("stat")).unwrap_or_default();
            sum += ticks_of(&s);
        }
    }
    sum
}

fn ticks_of(stat: &str) -> u64 {
    let after = stat.rsplit_once(')').map_or("", |(_, r)| r);
    let f: Vec<u64> = after
        .split_whitespace()
        .map(|x| x.parse().unwrap_or(0))
        .collect();
    f.get(11).copied().unwrap_or(0) + f.get(12).copied().unwrap_or(0)
}

/// Microseconds of CPU per unit (USER_HZ = 100).
pub(crate) fn us_per(units: u64, ticks: u64) -> f64 {
    if units == 0 {
        0.0
    } else {
        ticks as f64 * 10_000.0 / units as f64
    }
}

pub(crate) fn wait_for(what: &str, secs: u64, mut f: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(secs);
    while !f() {
        if Instant::now() >= end {
            eprintln!("timed out waiting for {what}");
            return false;
        }
        thread::sleep(Duration::from_millis(10));
    }
    true
}

/// The `/stats` text the server examples answer: one line per hub stream,
/// `path<TAB>packets_in<TAB>publishing<TAB>subscribers`.
pub(crate) fn parse_stats(body: &str) -> HashMap<String, (u64, bool, usize)> {
    let mut map = HashMap::new();
    for line in body.lines() {
        let p: Vec<&str> = line.split('\t').collect();
        if p.len() == 4 {
            map.insert(
                p[0].to_owned(),
                (
                    p[1].parse().unwrap_or(0),
                    p[2] == "1",
                    p[3].parse().unwrap_or(0),
                ),
            );
        }
    }
    map
}

/// A small HTTP/1.1 keep-alive client for the benchmark loads.
pub(crate) struct HttpClient {
    addr: SocketAddr,
    stream: Option<TcpStream>,
    buf: Vec<u8>,
}

impl HttpClient {
    pub(crate) fn new(addr: SocketAddr) -> HttpClient {
        HttpClient {
            addr,
            stream: None,
            buf: Vec::new(),
        }
    }

    fn connect(&mut self) -> std::io::Result<()> {
        let s = TcpStream::connect(self.addr)?;
        s.set_nodelay(true)?;
        s.set_read_timeout(Some(Duration::from_secs(10)))?;
        self.stream = Some(s);
        self.buf.clear();
        Ok(())
    }

    pub(crate) fn request(
        &mut self,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> std::io::Result<(u16, Vec<u8>)> {
        for attempt in 0..2 {
            if self.stream.is_none() {
                self.connect()?;
            }
            match self.try_request(method, path, content_type, body) {
                Ok(r) => return Ok(r),
                Err(_e) if attempt == 0 => {
                    self.stream = None;
                    self.buf.clear();
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    fn try_request(
        &mut self,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> std::io::Result<(u16, Vec<u8>)> {
        let s = self.stream.as_mut().unwrap();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\nContent-Length: {}\r\n",
            body.len()
        );
        if let Some(ct) = content_type {
            req.push_str(&format!("Content-Type: {ct}\r\n"));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes())?;
        s.write_all(body)?;
        let head_end = loop {
            if let Some(p) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break p + 4;
            }
            let mut tmp = [0u8; 8192];
            let n = s.read(&mut tmp)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "http eof",
                ));
            }
            self.buf.extend_from_slice(&tmp[..n]);
        };
        let head = String::from_utf8_lossy(&self.buf[..head_end]).to_ascii_lowercase();
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let mut len: Option<usize> = None;
        let mut close = false;
        for line in head.split("\r\n") {
            if let Some(v) = line.strip_prefix("content-length:") {
                len = v.trim().parse().ok();
            }
            if let Some(v) = line.strip_prefix("connection:") {
                close = v.trim() == "close";
            }
        }
        let body = if let Some(len) = len {
            while self.buf.len() < head_end + len {
                let mut tmp = [0u8; 8192];
                let n = s.read(&mut tmp)?;
                if n == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "http body eof",
                    ));
                }
                self.buf.extend_from_slice(&tmp[..n]);
            }
            let b = self.buf[head_end..head_end + len].to_vec();
            self.buf.drain(..head_end + len);
            b
        } else {
            let mut b = self.buf[head_end..].to_vec();
            self.buf.clear();
            let mut tmp = [0u8; 8192];
            loop {
                let n = s.read(&mut tmp)?;
                if n == 0 {
                    break;
                }
                b.extend_from_slice(&tmp[..n]);
            }
            close = true;
            b
        };
        if close {
            self.stream = None;
        }
        Ok((status, body))
    }
}

/// One-shot HTTP GET (a fresh connection, `Connection: close`).
pub(crate) fn http_get(addr: SocketAddr, path: &str) -> std::io::Result<(u16, Vec<u8>)> {
    let mut c = HttpClient::new(addr);
    let r = c.request("GET", path, None, &[])?;
    Ok(r)
}

/// The server's stream table (`/stats`).
pub(crate) fn stats(addr: SocketAddr) -> std::io::Result<HashMap<String, (u64, bool, usize)>> {
    let (status, body) = http_get(addr, "/stats")?;
    if status != 200 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("stats status {status}"),
        ));
    }
    Ok(parse_stats(&String::from_utf8_lossy(&body)))
}

/// The non-comment URIs of an HLS playlist.
pub(crate) fn playlist_uris(body: &str) -> Vec<String> {
    body.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

/// Resolves a playlist URI against the playlist's path.
pub(crate) fn resolve_uri(playlist: &str, uri: &str) -> String {
    if uri.starts_with('/') {
        uri.to_owned()
    } else {
        match playlist.rsplit_once('/') {
            Some((dir, _)) => format!("{dir}/{uri}"),
            None => format!("/{uri}"),
        }
    }
}

/// A minimal RTSP/1.0 client: DESCRIBE requests on one keep-alive connection.
pub(crate) struct RtspClient {
    addr: SocketAddr,
    stream: Option<TcpStream>,
    buf: Vec<u8>,
    cseq: u32,
}

impl RtspClient {
    pub(crate) fn new(addr: SocketAddr) -> RtspClient {
        RtspClient {
            addr,
            stream: None,
            buf: Vec::new(),
            cseq: 1,
        }
    }

    fn connect(&mut self) -> std::io::Result<()> {
        let s = TcpStream::connect(self.addr)?;
        s.set_nodelay(true)?;
        s.set_read_timeout(Some(Duration::from_secs(10)))?;
        self.stream = Some(s);
        self.buf.clear();
        Ok(())
    }

    /// Sends `DESCRIBE <uri>` and returns the RTSP status code.
    pub(crate) fn describe(&mut self, uri: &str) -> std::io::Result<u16> {
        for attempt in 0..2 {
            if self.stream.is_none() {
                self.connect()?;
            }
            match self.try_describe(uri) {
                Ok(r) => return Ok(r),
                Err(_e) if attempt == 0 => {
                    self.stream = None;
                    self.buf.clear();
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    fn try_describe(&mut self, uri: &str) -> std::io::Result<u16> {
        let s = self.stream.as_mut().unwrap();
        let cseq = self.cseq;
        self.cseq += 1;
        let req = format!(
            "DESCRIBE {uri} RTSP/1.0\r\nCSeq: {cseq}\r\nAccept: application/sdp\r\nUser-Agent: media-roles-bench\r\n\r\n"
        );
        s.write_all(req.as_bytes())?;
        let head_end = loop {
            if let Some(p) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break p + 4;
            }
            let mut tmp = [0u8; 8192];
            let n = s.read(&mut tmp)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "rtsp eof",
                ));
            }
            self.buf.extend_from_slice(&tmp[..n]);
        };
        let head = String::from_utf8_lossy(&self.buf[..head_end]).to_ascii_lowercase();
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let mut len: Option<usize> = None;
        for line in head.split("\r\n") {
            if let Some(v) = line.strip_prefix("content-length:") {
                len = v.trim().parse().ok();
            }
        }
        if let Some(len) = len {
            while self.buf.len() < head_end + len {
                let mut tmp = [0u8; 8192];
                let n = s.read(&mut tmp)?;
                if n == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "rtsp body eof",
                    ));
                }
                self.buf.extend_from_slice(&tmp[..n]);
            }
            self.buf.drain(..head_end + len);
        } else {
            self.buf.drain(..head_end);
        }
        Ok(status)
    }
}

/// The H.264/Opus WHEP test offer (no candidates: the engine here is a mock).
pub(crate) const OFFER: &str = "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\n";

/// A mock WebRTC engine: the WHEP offer path (SDP parse, hub publish check, wait bookkeeping,
/// answer write) is the real `WhipServer`; only the media engine is a stub.
pub(crate) struct MockEngine;

pub(crate) struct MockSession;

impl WebRtcSession for MockSession {
    fn trickle(&mut self, _fragment: &str) -> Result<(), WhipError> {
        Ok(())
    }
    fn close(&mut self) {}
}

impl WebRtcEngine for MockEngine {
    fn publish(&self, info: &OfferInfo, publisher: Publisher) -> Result<Answer, WhipError> {
        publisher.set_tracks(opus_tracks());
        Ok(Answer::new(
            format!("v=0\r\ns=answer-{}\r\n", info.path),
            Box::new(MockSession),
        ))
    }
    fn play(&self, info: &OfferInfo, _hub: &Hub) -> Result<Answer, WhipError> {
        Ok(Answer::new(
            format!("v=0\r\ns=play-{}\r\n", info.path),
            Box::new(MockSession),
        ))
    }
}

/// An atomically counted error/event counter for the load modes.
pub(crate) struct Counter(AtomicU64);

impl Counter {
    pub(crate) fn new() -> Counter {
        Counter(AtomicU64::new(0))
    }
    pub(crate) fn add(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }
    pub(crate) fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}
