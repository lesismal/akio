//! The listener side of the handshake: a stateless induction answered with a SYN cookie, and
//! a conclusion that becomes a [`Conn`] once accepted. Also the stream ID syntax.

use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, SocketAddr},
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use akio_crypto::hash::Sha256;

use super::{
    conn::{Config, Conn, RejectReason, rand_u32, socket_id_of},
    crypto::{Cryptor, KeyMaterial, derive_kek, random},
    packet::*,
};

const COOKIE_BUCKET: u64 = 60;

/// A conclusion accepted this long ago cannot be replayed to create another session.
const REPLAY_WINDOW: Duration = Duration::from_secs(2 * COOKIE_BUCKET);
const MAX_RECENT: usize = 4096;
/// Failed conclusions per source address in this window, then a short lockout.
const AUTH_FAIL_WINDOW: Duration = Duration::from_secs(10);
const AUTH_FAIL_LIMIT: u32 = 16;
const AUTH_LOCKOUT: Duration = Duration::from_secs(10);
const AUTH_MAX_SOURCES: usize = 1024;

/// What a caller asks for in its conclusion, for [`Listener`]'s accept decision.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Request {
    /// The caller's address.
    pub remote: SocketAddr,
    /// The caller's socket ID.
    pub peer_socket_id: u32,
    /// The stream ID it sent (empty when none).
    pub stream_id: String,
    /// Whether it encrypts.
    pub encrypted: bool,
    /// The larger of the latencies it proposed.
    pub latency: Duration,
}

type KekCache = HashMap<(String, [u8; 8], usize), Vec<u8>>;

/// The listener half of the handshake (sans-IO).
pub struct Listener {
    secret: [u8; 32],
    keks: Mutex<KekCache>,
    /// Recently accepted conclusions by source address and caller socket ID, so a replay
    /// within the cookie validity window cannot recreate an ended session.
    recent: Mutex<HashMap<(SocketAddr, u32), Instant>>,
    /// Failed conclusion attempts by source IP in the current window.
    failures: Mutex<HashMap<IpAddr, Failures>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

#[derive(Clone, Copy)]
struct Failures {
    count: u32,
    since: Instant,
    blocked_until: Option<Instant>,
}

impl fmt::Debug for Listener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Listener").finish_non_exhaustive()
    }
}

impl Default for Listener {
    fn default() -> Self {
        Listener::new()
    }
}

/// Whether `b` is a handshake, with the caller's socket ID and whether it is an induction.
pub(crate) fn is_handshake(b: &[u8]) -> Option<(u32, bool)> {
    let h = Header::parse(b)?;
    if !h.ctrl || h.typ != CTRL_HANDSHAKE {
        return None;
    }
    let hs = Handshake::parse(&b[HEADER_SIZE..])?;
    Some((hs.socket_id, hs.typ == HS_INDUCTION))
}

pub(crate) fn peer_ip(a: SocketAddr) -> [u8; 16] {
    let mut ip = [0u8; 16];
    match a {
        SocketAddr::V4(v) => {
            let o = v.ip().octets();
            ip[..4].copy_from_slice(&[o[3], o[2], o[1], o[0]]);
        }
        SocketAddr::V6(v) => {
            let o = v.ip().octets();
            for (i, w) in o.chunks_exact(4).enumerate() {
                ip[i * 4..i * 4 + 4].copy_from_slice(&[w[3], w[2], w[1], w[0]]);
            }
        }
    }
    ip
}

impl Listener {
    /// A listener with a fresh cookie secret.
    pub fn new() -> Listener {
        let mut secret = [0u8; 32];
        random(&mut secret);
        Listener {
            secret,
            keks: Mutex::new(HashMap::new()),
            recent: Mutex::new(HashMap::new()),
            failures: Mutex::new(HashMap::new()),
        }
    }

    fn cookie(&self, addr: SocketAddr, bucket: u64) -> u32 {
        let mut h = Sha256::new();
        h.update(&self.secret);
        h.update(addr.to_string().as_bytes());
        h.update(&bucket.to_be_bytes());
        let s = h.finalize();
        match u32::from_be_bytes([s[0], s[1], s[2], s[3]]) {
            0 => 1,
            c => c,
        }
    }

    fn bucket() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() / COOKIE_BUCKET)
    }

    fn kek(&self, pass: &str, salt: &[u8; 16], len: usize) -> Vec<u8> {
        let mut s8 = [0u8; 8];
        s8.copy_from_slice(&salt[8..]);
        let key = (pass.to_owned(), s8, len);
        if let Some(k) = lock(&self.keks).get(&key) {
            return k.clone();
        }
        // PBKDF2 runs without the cache lock: a slow derivation for one source must not
        // stall other handshakes.
        let k = derive_kek(pass, salt, len);
        let mut keks = lock(&self.keks);
        if keks.len() >= 256 {
            keks.clear();
        }
        keks.insert(key, k.clone());
        k
    }

    fn blocked(&self, from: SocketAddr, now: Instant) -> bool {
        lock(&self.failures)
            .get(&from.ip())
            .is_some_and(|e| e.blocked_until.is_some_and(|u| now < u))
    }

    fn note_failure(&self, from: SocketAddr, now: Instant) {
        let ip = from.ip();
        let mut failures = lock(&self.failures);
        if failures.len() >= AUTH_MAX_SOURCES && !failures.contains_key(&ip) {
            failures.retain(|_, e| match e.blocked_until {
                Some(u) => u > now,
                None => now.saturating_duration_since(e.since) < AUTH_FAIL_WINDOW,
            });
            if failures.len() >= AUTH_MAX_SOURCES {
                if let Some(k) = failures
                    .iter()
                    .min_by_key(|(_, e)| e.since)
                    .map(|(k, _)| *k)
                {
                    failures.remove(&k);
                }
            }
        }
        let e = failures.entry(ip).or_insert(Failures {
            count: 0,
            since: now,
            blocked_until: None,
        });
        if e.blocked_until.is_some_and(|u| now >= u)
            || (e.blocked_until.is_none()
                && now.saturating_duration_since(e.since) >= AUTH_FAIL_WINDOW)
        {
            e.count = 0;
            e.since = now;
            e.blocked_until = None;
        }
        e.count = e.count.saturating_add(1);
        if e.count >= AUTH_FAIL_LIMIT {
            e.blocked_until = Some(now + AUTH_LOCKOUT);
        }
    }

    fn note_success(&self, from: SocketAddr) {
        lock(&self.failures).remove(&from.ip());
    }

    fn replayed(&self, from: SocketAddr, socket_id: u32, now: Instant) -> bool {
        lock(&self.recent)
            .get(&(from, socket_id))
            .is_some_and(|&t| now.saturating_duration_since(t) < REPLAY_WINDOW)
    }

    /// Claims an accepted conclusion before its potentially slow accept/key derivation, so a
    /// concurrent duplicate cannot slip through while the claim is being processed.
    fn claim_recent(&self, from: SocketAddr, socket_id: u32, now: Instant) -> bool {
        let mut recent = lock(&self.recent);
        recent.retain(|_, t| now.saturating_duration_since(*t) < REPLAY_WINDOW);
        if recent.contains_key(&(from, socket_id)) {
            return false;
        }
        if recent.len() >= MAX_RECENT {
            if let Some(k) = recent.iter().min_by_key(|(_, t)| **t).map(|(k, _)| *k) {
                recent.remove(&k);
            }
        }
        recent.insert((from, socket_id), now);
        true
    }

    fn forget_recent(&self, from: SocketAddr, socket_id: u32, now: Instant) {
        let mut recent = lock(&self.recent);
        if recent.get(&(from, socket_id)) == Some(&now) {
            recent.remove(&(from, socket_id));
        }
    }

    /// The [`Request`] of an authenticated conclusion, without accepting it: the cookie
    /// matches this address and bucket, and it is not a recent replay or a blocked source.
    /// Lets a server keep an existing session until a restart has passed authentication.
    pub(crate) fn authenticated_request(
        &self,
        b: &[u8],
        from: SocketAddr,
        now: Instant,
    ) -> Option<Request> {
        let h = Header::parse(b)?;
        if !h.ctrl || h.typ != CTRL_HANDSHAKE {
            return None;
        }
        let hs = Handshake::parse(&b[HEADER_SIZE..])?;
        if hs.typ != HS_CONCLUSION || self.blocked(from, now) {
            return None;
        }
        let bucket = Listener::bucket();
        if hs.cookie != self.cookie(from, bucket)
            && hs.cookie != self.cookie(from, bucket.wrapping_sub(1))
        {
            return None;
        }
        if self.replayed(from, hs.socket_id, now) {
            return None;
        }
        let ext = hs.hs.filter(|_| hs.version == 5 && !hs.hs_rsp)?;
        Some(Request {
            remote: from,
            peer_socket_id: hs.socket_id,
            stream_id: hs.stream_id.unwrap_or_default(),
            encrypted: hs.km.is_some(),
            latency: Duration::from_millis(u64::from(ext.rcv_delay.max(ext.snd_delay))),
        })
    }

    /// Handles a handshake datagram from `from`: answers an induction (into `out`) and turns
    /// an accepted conclusion into a connected [`Conn`] (whose response is in its output).
    /// `accept` decides from the [`Request`], returning the connection's configuration or a
    /// rejection, which is answered too.
    pub fn handle(
        &self,
        b: &[u8],
        from: SocketAddr,
        now: Instant,
        out: &mut Vec<Vec<u8>>,
        accept: impl FnOnce(&Request) -> Result<Config, RejectReason>,
    ) -> Option<Conn> {
        let h = Header::parse(b)?;
        if !h.ctrl || h.typ != CTRL_HANDSHAKE {
            return None;
        }
        let hs = Handshake::parse(&b[HEADER_SIZE..])?;
        let bucket = Listener::bucket();
        match hs.typ {
            HS_INDUCTION => {
                let resp = Handshake {
                    version: 5,
                    ext_field: SRT_MAGIC,
                    isn: hs.isn,
                    mtu: hs.mtu,
                    flow_window: hs.flow_window,
                    typ: HS_INDUCTION,
                    socket_id: 0,
                    cookie: self.cookie(from, bucket),
                    peer_ip: peer_ip(from),
                    ..Handshake::default()
                };
                let mut v = Vec::new();
                Header {
                    ctrl: true,
                    typ: CTRL_HANDSHAKE,
                    dst: hs.socket_id,
                    ..Header::default()
                }
                .write(&mut v);
                resp.write(&mut v);
                out.push(v);
                None
            }
            HS_CONCLUSION => {
                if self.blocked(from, now) {
                    return None;
                }
                if hs.cookie != self.cookie(from, bucket)
                    && hs.cookie != self.cookie(from, bucket.wrapping_sub(1))
                {
                    self.note_failure(from, now);
                    return None;
                }
                if self.replayed(from, hs.socket_id, now) {
                    self.note_failure(from, now);
                    return None;
                }
                if !self.claim_recent(from, hs.socket_id, now) {
                    self.note_failure(from, now);
                    return None;
                }
                let res = self.conclusion(&h, &hs, from, now, out, accept);
                if res.is_some() {
                    self.note_success(from);
                } else {
                    self.forget_recent(from, hs.socket_id, now);
                    self.note_failure(from, now);
                }
                res
            }
            _ => None,
        }
    }

    fn conclusion(
        &self,
        h: &Header,
        hs: &Handshake,
        from: SocketAddr,
        now: Instant,
        out: &mut Vec<Vec<u8>>,
        accept: impl FnOnce(&Request) -> Result<Config, RejectReason>,
    ) -> Option<Conn> {
        let reject = |r: RejectReason, out: &mut Vec<Vec<u8>>| {
            let mut resp = hs.clone();
            resp.typ = HS_REJECT_BASE + r.0;
            resp.hs = None;
            resp.km = None;
            resp.stream_id = None;
            let mut v = Vec::new();
            Header {
                ctrl: true,
                typ: CTRL_HANDSHAKE,
                dst: hs.socket_id,
                ..Header::default()
            }
            .write(&mut v);
            resp.write(&mut v);
            out.push(v);
            None
        };
        let Some(ext) = hs.hs.filter(|_| hs.version == 5 && !hs.hs_rsp) else {
            return reject(RejectReason::VERSION, out);
        };
        let req = Request {
            remote: from,
            peer_socket_id: hs.socket_id,
            stream_id: hs.stream_id.clone().unwrap_or_default(),
            encrypted: hs.km.is_some(),
            latency: Duration::from_millis(u64::from(ext.rcv_delay.max(ext.snd_delay))),
        };
        let mut cfg = match accept(&req) {
            Ok(c) => c,
            Err(r) => return reject(r, out),
        };
        cfg.stream_id = String::new();
        if cfg.check().is_err() {
            return reject(RejectReason::SYSTEM, out);
        }
        let mut c = Conn::new(cfg, now);
        c.stream_id = req.stream_id;
        match (&c.cfg.passphrase.clone(), &hs.km) {
            (None, Some(_)) | (Some(_), None) => return reject(RejectReason::UNSECURE, out),
            (Some(pass), Some(km)) => {
                let Ok(km) = KeyMaterial::decode(km, |s, l| self.kek(pass, s, l)) else {
                    return reject(RejectReason::BAD_SECRET, out);
                };
                let Some(crypt) = Cryptor::new(&km) else {
                    return reject(RejectReason::BAD_SECRET, out);
                };
                c.kk = if km.even.is_some() { KK_EVEN } else { KK_ODD };
                c.cfg.pbkeylen = km.key_len;
                c.crypt = Some(crypt);
                c.note_km_salt(km.salt);
                c.km = Some(km);
            }
            (None, None) => {}
        }
        c.socket_id = socket_id_of(rand_u32());
        c.peer_id = hs.socket_id;
        // Each direction gets its own random ISN: sharing the caller's ISN would reuse the
        // same AES-CTR keystream for equal sequence numbers in both directions.
        let server_isn = rand_u32() & (MAX_SEQ - 1);
        c.isn = server_isn;
        c.snd_base = server_isn;
        c.snd_next = server_isn;
        c.rcv_base = hs.isn;
        c.rcv_max = hs.isn;
        c.ack_acked = hs.isn;
        let mine = c.cfg.latency.as_micros() as i64;
        c.rcv_latency = mine.max(i64::from(ext.snd_delay) * 1000);
        c.snd_latency = mine.max(i64::from(ext.rcv_delay) * 1000);
        if hs.flow_window > 0 {
            c.peer_flow_window = hs.flow_window.min(1 << 20) as usize;
        }
        let mut resp = Handshake {
            version: 5,
            ext_field: EXT_FLAG_HSREQ,
            isn: server_isn,
            mtu: hs.mtu,
            flow_window: c.cfg.flow_window as u32,
            typ: HS_CONCLUSION,
            socket_id: c.socket_id,
            cookie: hs.cookie,
            peer_ip: peer_ip(from),
            hs: Some(HsExt {
                version: SRT_VERSION,
                flags: Conn::srt_flags(),
                rcv_delay: (c.rcv_latency / 1000).min(i64::from(u16::MAX)) as u16,
                snd_delay: (c.snd_latency / 1000).min(i64::from(u16::MAX)) as u16,
            }),
            hs_rsp: true,
            ..Handshake::default()
        };
        if let Some(km) = &hs.km {
            resp.encryption = hs.encryption;
            resp.ext_field |= EXT_FLAG_KMREQ;
            resp.km = Some(km.clone());
            resp.km_rsp = true;
        }
        let mut v = Vec::new();
        Header {
            ctrl: true,
            typ: CTRL_HANDSHAKE,
            dst: hs.socket_id,
            ..Header::default()
        }
        .write(&mut v);
        resp.write(&mut v);
        c.hs_resp = Some(v.clone());
        out.push(v);
        c.connected_at(now, h.ts);
        Some(c)
    }
}

/// What a stream ID asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Mode {
    /// Play (`m=request`, the default).
    #[default]
    Request,
    /// Publish (`m=publish`).
    Publish,
    /// Both ways (`m=bidirectional`).
    Bidirectional,
}

/// A parsed stream ID: plain (`app/stream?query`) or in the access control syntax
/// (`#!::r=app/stream,m=publish,u=user`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamId {
    /// The resource (`r=`), the hub path.
    pub resource: String,
    /// The mode (`m=`).
    pub mode: Mode,
    /// The user (`u=`).
    pub user: String,
    /// The session (`s=`).
    pub session: String,
    /// The query: of a plain stream ID, or of the access control syntax's resource
    /// (`#!::r=live/cam?token=T,m=publish`), split off `resource`.
    pub query: String,
    /// Every `key=value` of the access control syntax.
    pub params: Vec<(String, String)>,
}

impl StreamId {
    /// Parses a stream ID; `None` when it names no resource (an `r=` that is only a
    /// query among them) or is malformed.
    pub fn parse(s: &str) -> Option<StreamId> {
        let mut id = StreamId::default();
        let Some(body) = s.strip_prefix("#!::") else {
            let (r, q) = s.split_once('?').unwrap_or((s, ""));
            id.resource = r.trim_start_matches('/').to_owned();
            id.query = q.to_owned();
            return (!id.resource.is_empty()).then_some(id);
        };
        for kv in body.split(',') {
            let (k, v) = kv.split_once('=')?;
            if k.is_empty() {
                return None;
            }
            match k {
                "r" => {
                    // The resource's query is split off as a plain stream ID's is
                    // (fit's `parseStreamID`); `params` keeps `r=` as it came.
                    let (r, q) = v.split_once('?').unwrap_or((v, ""));
                    id.resource = r.trim_start_matches('/').to_owned();
                    id.query = q.to_owned();
                }
                "m" => {
                    id.mode = match v {
                        "request" => Mode::Request,
                        "publish" => Mode::Publish,
                        "bidirectional" => Mode::Bidirectional,
                        _ => return None,
                    }
                }
                "u" => id.user = v.to_owned(),
                "s" => id.session = v.to_owned(),
                _ => {}
            }
            id.params.push((k.to_owned(), v.to_owned()));
        }
        (!id.resource.is_empty()).then_some(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A caller's conclusion datagram after the listener answered its induction.
    fn conclusion(listener: &Listener, from: SocketAddr, now: Instant, cfg: Config) -> Vec<u8> {
        let mut caller = Conn::caller(cfg, now).unwrap();
        let mut out = Vec::new();
        for b in caller.take_output() {
            assert!(
                listener
                    .handle(&b, from, now, &mut out, |_| Ok(Config::default()))
                    .is_none()
            );
        }
        assert_eq!(out.len(), 1);
        caller.handle(&out.pop().unwrap(), now);
        let mut concl = caller.take_output();
        assert_eq!(concl.len(), 1);
        concl.pop().unwrap()
    }

    #[test]
    fn a_conclusion_cannot_be_replayed() {
        let now = Instant::now();
        let from: SocketAddr = "127.0.0.1:9000".parse().unwrap();
        let other: SocketAddr = "127.0.0.1:9002".parse().unwrap();
        let l = Listener::new();
        let c = conclusion(&l, from, now, Config::default());
        assert!(l.authenticated_request(&c, from, now).is_some());
        assert!(
            l.authenticated_request(&c, other, now).is_none(),
            "a conclusion authenticated for another source address"
        );
        let mut out = Vec::new();
        assert!(
            l.handle(&c, from, now, &mut out, |_| Ok(Config::default()))
                .is_some()
        );
        assert!(l.authenticated_request(&c, from, now).is_none());
        let mut out = Vec::new();
        assert!(
            l.handle(&c, from, now, &mut out, |_| Ok(Config::default()))
                .is_none()
        );
        assert!(out.is_empty(), "a replayed conclusion was answered");
    }

    #[test]
    fn failed_conclusions_lock_out_the_source() {
        let now = Instant::now();
        let from: SocketAddr = "127.0.0.1:9001".parse().unwrap();
        let l = Listener::new();
        let c = conclusion(&l, from, now, Config::default());
        assert!(
            l.handle(&c, from, now, &mut Vec::new(), |_| Ok(Config::default()))
                .is_some()
        );
        for _ in 0..AUTH_FAIL_LIMIT {
            let mut out = Vec::new();
            assert!(
                l.handle(&c, from, now, &mut out, |_| Ok(Config::default()))
                    .is_none()
            );
            assert!(out.is_empty());
        }
        let fresh = conclusion(&l, from, now, Config::default());
        let mut out = Vec::new();
        assert!(
            l.handle(&fresh, from, now, &mut out, |_| Ok(Config::default()))
                .is_none(),
            "a blocked source still reached the accept path"
        );
        assert!(out.is_empty());

        let after = now + AUTH_LOCKOUT;
        let fresh = conclusion(&l, from, after, Config::default());
        assert!(
            l.handle(&fresh, from, after, &mut Vec::new(), |_| Ok(
                Config::default()
            ))
            .is_some(),
            "the source was not released after the lockout"
        );
    }

    #[test]
    fn listener_picks_its_own_isn() {
        let now = Instant::now();
        let from: SocketAddr = "127.0.0.1:9003".parse().unwrap();
        let l = Listener::new();
        let mut caller = Conn::caller(Config::default(), now).unwrap();
        let caller_isn = caller.isn;
        let mut out = Vec::new();
        for b in caller.take_output() {
            assert!(
                l.handle(&b, from, now, &mut out, |_| Ok(Config::default()))
                    .is_none()
            );
        }
        caller.handle(&out.pop().unwrap(), now);
        let c = caller.take_output().pop().unwrap();
        let mut out = Vec::new();
        let server = l
            .handle(&c, from, now, &mut out, |_| Ok(Config::default()))
            .unwrap();
        assert_eq!(server.rcv_base, caller_isn);
        assert_ne!(server.isn, caller_isn);
        assert_eq!((server.snd_base, server.snd_next), (server.isn, server.isn));
        let resp = server.hs_resp.as_ref().unwrap();
        let hs = Handshake::parse(&resp[HEADER_SIZE..]).unwrap();
        assert_eq!(
            hs.isn, server.isn,
            "the response carries the listener's own ISN"
        );
    }

    #[test]
    fn accept_runs_without_a_listener_wide_lock() {
        use std::sync::{Arc, Barrier};
        let now = Instant::now();
        let a: SocketAddr = "127.0.0.1:9004".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:9005".parse().unwrap();
        let l = Listener::new();
        let ca = conclusion(&l, a, now, Config::default());
        let cb = conclusion(&l, b, now, Config::default());
        let l = Arc::new(l);
        let barrier = Arc::new(Barrier::new(3));
        let spawn = |from: SocketAddr, c: Vec<u8>| {
            let l = l.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let mut out = Vec::new();
                let r = l.handle(&c, from, now, &mut out, |_| {
                    barrier.wait();
                    Ok(Config::default())
                });
                assert!(r.is_some());
            })
        };
        let ta = spawn(a, ca);
        let tb = spawn(b, cb);
        barrier.wait();
        ta.join().unwrap();
        tb.join().unwrap();
    }

    #[test]
    fn stream_ids() {
        let id = StreamId::parse("#!::r=live/s,m=publish,u=bob,x=1").unwrap();
        assert_eq!(id.resource, "live/s");
        assert_eq!(id.mode, Mode::Publish);
        assert_eq!(id.user, "bob");
        assert_eq!(id.params.len(), 4);
        let p = StreamId::parse("/live/s?token=x").unwrap();
        assert_eq!(
            (p.resource.as_str(), p.query.as_str()),
            ("live/s", "token=x")
        );
        assert_eq!(p.mode, Mode::Request);
        assert!(StreamId::parse("").is_none());
        assert!(StreamId::parse("#!::m=publish").is_none());
        assert!(StreamId::parse("#!::r=a,m=bogus").is_none());
        assert!(StreamId::parse("#!::r=a,junk").is_none());
    }

    #[test]
    fn access_control_resource_query() {
        let id = StreamId::parse("#!::r=/live/cam?token=T&x=1,m=publish").unwrap();
        assert_eq!(id.resource, "live/cam");
        assert_eq!(id.query, "token=T&x=1");
        assert_eq!(id.mode, Mode::Publish);
        assert_eq!(id.params[0], ("r".into(), "/live/cam?token=T&x=1".into()));
        let id = StreamId::parse("#!::m=request,r=live/cam?").unwrap();
        assert_eq!((id.resource.as_str(), id.query.as_str()), ("live/cam", ""));
        assert_eq!(StreamId::parse("#!::r=live/cam").unwrap().query, "");
        assert!(StreamId::parse("#!::r=?token=T,m=publish").is_none());
        assert!(StreamId::parse("#!::r=/?token=T").is_none());
        assert!(StreamId::parse("?token=T").is_none());
    }
}
