//! WHIP (RFC 9725, WebRTC-HTTP ingestion) and WHEP (WebRTC-HTTP egress) signalling as
//! akio-http routes, in front of the [`Hub`].
//!
//! The HTTP side is complete: `POST` of an `application/sdp` offer to `/whip/<path>` (publish)
//! or `/whep/<path>` (play) answers `201 Created` with the answer SDP and a `Location` for the
//! session resource; `DELETE` on that resource ends the session; `PATCH` with
//! `application/trickle-ice-sdpfrag` passes trickled candidates (204) or answers 405 when the
//! engine does not take them; `OPTIONS` answers the CORS preflight with `Accept-Post`. Publishes
//! go through [`Hub::reserve`], so the hub's `on_publish` hook authorizes WHIP like every other
//! ingest (the `Authorization: Bearer` token is passed in [`PeerInfo::query`] as
//! `token=<value>` when the URL has no query).
//!
//! The media side (ICE, DTLS-SRTP, RTP) is a [`WebRtcEngine`], turning an offer into an
//! answer and bridging media into the [`Publisher`] it is handed (WHIP) or out of a hub
//! subscription it makes itself (WHEP). With the `webrtc` cargo feature,
//! `akio_media::webrtc::RtcMedia` is that engine on the in-house WebRTC stack (`akio-webrtc`).
//! [`NoMedia`] is the placeholder engine: every offer gets `501 Not Implemented`.
//!
//! A WHEP offer for a stream with no publisher is answered 404 at once, unless
//! [`WhipConfig::play_wait`] is set: then the request is held (detached from its connection,
//! the I/O thread goes on) behind a hub subscription that waits for the stream, and answered
//! when the stream has tracks, 404 when no publisher comes within the wait, 503 when
//! [`WhipConfig::max_play_waiters`] offers already wait. A client that goes away while its
//! offer waits frees its place.

use std::{
    collections::HashMap,
    fmt,
    sync::{
        Arc, Mutex, MutexGuard, TryLockError, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use akio_http::{Context, Detached, Method, Response, Router};

use crate::{
    av::{Packet, Tracks},
    hub::{Hub, HubError, PeerInfo, Publisher, Sink, SubscribeOptions, Subscription},
    sdp,
};

/// Default [`WhipConfig::max_play_waiters`].
pub const DEFAULT_MAX_PLAY_WAITERS: usize = 1024;

/// Why an offer or a session operation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WhipError {
    /// The engine does not carry media (501).
    NotImplemented,
    /// The offer is unusable, with a reason (400).
    BadOffer(String),
    /// No codec of the offer is supported (406).
    Unsupported,
    /// The operation is not supported, such as trickle ICE (405).
    NotAllowed,
    /// The hub refused (busy path, hook, missing stream, limits).
    Hub(HubError),
    /// Anything else (500).
    Internal(String),
}

impl fmt::Display for WhipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WhipError::NotImplemented => f.write_str("WebRTC media is not available"),
            WhipError::BadOffer(r) => write!(f, "bad offer: {r}"),
            WhipError::Unsupported => f.write_str("no supported codec in the offer"),
            WhipError::NotAllowed => f.write_str("operation not allowed"),
            WhipError::Hub(e) => write!(f, "{e}"),
            WhipError::Internal(r) => write!(f, "internal error: {r}"),
        }
    }
}

impl std::error::Error for WhipError {}

impl WhipError {
    fn status(&self) -> u16 {
        match self {
            WhipError::NotImplemented => 501,
            WhipError::BadOffer(_) => 400,
            WhipError::Unsupported => 406,
            WhipError::NotAllowed => 405,
            WhipError::Hub(HubError::NotFound | HubError::Unpublished) => 404,
            WhipError::Hub(HubError::StreamBusy) => 409,
            WhipError::Hub(HubError::Denied(_)) => 403,
            WhipError::Hub(HubError::Limit | HubError::Closed) => 503,
            WhipError::Internal(_) => 500,
        }
    }
}

/// What a request to start a session carries besides the offer.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct OfferInfo {
    /// The hub path (`live/cam` for `/whip/live/cam`).
    pub path: String,
    /// The peer, protocol `whip` or `whep`.
    pub peer: PeerInfo,
    /// The offer as received.
    pub offer_text: String,
    /// The offer parsed.
    pub offer: sdp::Session,
}

/// A live WebRTC session the engine runs; dropped (or [`close`](Self::close)d) when the
/// client `DELETE`s its resource or the server shuts it.
pub trait WebRtcSession: Send + 'static {
    /// A trickle-ICE SDP fragment (`PATCH`). The default refuses (405).
    fn trickle(&mut self, _fragment: &str) -> Result<(), WhipError> {
        Err(WhipError::NotAllowed)
    }
    /// Ends the session.
    fn close(&mut self) {}
    /// Whether the session ended on its own (the peer closed: ICE consent lost, DTLS close,
    /// connect timeout). Closed sessions are dropped from the [`WhipServer`]'s table, so they
    /// stop counting against [`WhipConfig::max_sessions`]. The default is `false`.
    fn is_closed(&self) -> bool {
        false
    }
}

/// An answer to an offer and the session it starts.
#[non_exhaustive]
pub struct Answer {
    /// The answer SDP.
    pub sdp: String,
    /// The session.
    pub session: Box<dyn WebRtcSession>,
}

impl Answer {
    /// An answer with `sdp` for `session`.
    pub fn new(sdp: impl Into<String>, session: Box<dyn WebRtcSession>) -> Answer {
        Answer {
            sdp: sdp.into(),
            session,
        }
    }
}

impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Answer")
            .field("sdp", &self.sdp)
            .finish_non_exhaustive()
    }
}

/// The integration point for a WebRTC stack. Calls run on an HTTP connection's I/O thread
/// and must not block (gather host candidates at once, trickle the rest).
pub trait WebRtcEngine: Send + Sync + 'static {
    /// WHIP: answer `info.offer` and write what the peer sends into `publisher` (reserved for
    /// `info.path`: its first `set_tracks` makes the stream live, dropping it unpublishes).
    fn publish(&self, info: &OfferInfo, publisher: Publisher) -> Result<Answer, WhipError>;
    /// WHEP: answer `info.offer` and send the hub stream `info.path` to the peer (the engine
    /// subscribes to `hub` itself, typically through a [`crate::hub::Dropper`]).
    fn play(&self, info: &OfferInfo, hub: &Hub) -> Result<Answer, WhipError>;
}

/// The placeholder engine: every offer gets `501 Not Implemented`.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoMedia;

impl WebRtcEngine for NoMedia {
    fn publish(&self, _info: &OfferInfo, _publisher: Publisher) -> Result<Answer, WhipError> {
        Err(WhipError::NotImplemented)
    }
    fn play(&self, _info: &OfferInfo, _hub: &Hub) -> Result<Answer, WhipError> {
        Err(WhipError::NotImplemented)
    }
}

/// Configures a [`WhipServer`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct WhipConfig {
    /// Prefix of WHIP endpoints (`/whip` serves `/whip/<path>`).
    pub whip_prefix: String,
    /// Prefix of WHEP endpoints.
    pub whep_prefix: String,
    /// Prefix of session resources (`Location`).
    pub resource_prefix: String,
    /// Most concurrent sessions (each holds an ICE/DTLS/SRTP peer); past it offers are
    /// answered 503. Default 256; 0 removes the limit.
    pub max_sessions: usize,
    /// `Access-Control-Allow-Origin` value, `None` for no CORS headers.
    pub cors_origin: Option<String>,
    /// `Link` headers advertising ICE servers (RFC 9725 4.6), as full header values.
    pub ice_links: Vec<String>,
    /// How long a WHEP offer for a stream with no publisher waits for one: the request is
    /// held and answered once the stream has tracks, or 404 when none comes in time. Zero
    /// (the default) answers such an offer 404 at once.
    pub play_wait: Duration,
    /// Most WHEP offers waiting for a publisher at once ([`play_wait`](Self::play_wait));
    /// past it an offer that would wait is answered 503. Default
    /// [`DEFAULT_MAX_PLAY_WAITERS`] (1024); 0 lets no offer wait.
    pub max_play_waiters: usize,
}

impl Default for WhipConfig {
    fn default() -> Self {
        WhipConfig {
            whip_prefix: "/whip".to_owned(),
            whep_prefix: "/whep".to_owned(),
            resource_prefix: "/webrtc/session".to_owned(),
            max_sessions: 256,
            cors_origin: Some("*".to_owned()),
            ice_links: Vec::new(),
            play_wait: Duration::ZERO,
            max_play_waiters: DEFAULT_MAX_PLAY_WAITERS,
        }
    }
}

struct Entry {
    session: Mutex<Box<dyn WebRtcSession>>,
    /// The effective query token the offer was authorized with (the URL query, or
    /// `token=<Bearer>`), if it carried one. DELETE and PATCH must present it again.
    auth: Option<String>,
}

struct Inner {
    hub: Hub,
    engine: Arc<dyn WebRtcEngine>,
    cfg: WhipConfig,
    sessions: Mutex<HashMap<String, Arc<Entry>>>,
    /// WHEP offers waiting for a publisher, bounded by [`WhipConfig::max_play_waiters`].
    waiters: Mutex<HashMap<u64, Arc<Waiter>>>,
    next_waiter: AtomicU64,
    /// Set by [`WhipServer::close_all`]; no offer or wake may create a session afterwards.
    closed: AtomicBool,
}

/// A WHEP offer waiting for its stream's publisher.
struct Waiter {
    id: u64,
    state: Mutex<WaitState>,
    /// The credential of the waiting offer, checked again when it creates its session.
    auth: Option<String>,
}

#[derive(Default)]
struct WaitState {
    /// The held request and its offer; taken by whoever answers it (once).
    held: Option<(Detached, OfferInfo)>,
    /// The subscription waiting for the stream; closed once the offer is answered.
    sub: Option<Subscription>,
}

/// The hub side of a waiting offer: the first event (tracks, or the end of the wait) hands
/// the answer to the media timer thread, since it runs under the stream's mutex where
/// nothing may call into the hub (the engine subscribes) or answer a request.
struct WaitSink {
    srv: Weak<Inner>,
    waiter: Weak<Waiter>,
    fired: bool,
}

impl WaitSink {
    fn fire(&mut self, err: Option<HubError>) {
        if std::mem::replace(&mut self.fired, true) {
            return;
        }
        let (srv, waiter) = (self.srv.clone(), self.waiter.clone());
        crate::timer::after(Duration::ZERO, move || {
            if let (Some(srv), Some(w)) = (srv.upgrade(), waiter.upgrade()) {
                WhipServer(srv).wake(&w, err);
            }
        });
    }
}

impl Sink for WaitSink {
    fn on_tracks(&mut self, _tracks: &Tracks) {
        self.fire(None);
    }
    fn on_packet(&mut self, _pkt: &Arc<Packet>) {}
    fn on_close(&mut self, err: HubError) {
        self.fire(Some(err));
    }
}

/// The WHIP/WHEP endpoints. Cheap to clone; mount with [`routes`](Self::routes).
#[derive(Clone)]
pub struct WhipServer(Arc<Inner>);

impl fmt::Debug for WhipServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WhipServer")
            .field("cfg", &self.0.cfg)
            .field("sessions", &self.sessions())
            .field("play_waiters", &self.play_waiters())
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn random_id() -> String {
    let mut b = [0u8; 16];
    let _ = akio_crypto::rand::fill_random(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Whip,
    Whep,
}

impl WhipServer {
    /// Endpoints for `hub` whose media `engine` carries.
    pub fn new(hub: Hub, engine: Arc<dyn WebRtcEngine>, cfg: WhipConfig) -> WhipServer {
        WhipServer(Arc::new(Inner {
            hub,
            engine,
            cfg,
            sessions: Mutex::new(HashMap::new()),
            waiters: Mutex::new(HashMap::new()),
            next_waiter: AtomicU64::new(1),
            closed: AtomicBool::new(false),
        }))
    }

    /// The number of WHEP offers waiting for a publisher ([`WhipConfig::play_wait`]).
    pub fn play_waiters(&self) -> usize {
        lock(&self.0.waiters).len()
    }

    /// Probes sessions outside the map lock and collects those that have closed on their own.
    /// A session whose per-session mutex is busy (e.g. running `trickle`) is treated as active
    /// so slow callbacks never stall other clients.
    fn collect_closed(&self) -> Vec<(String, Arc<Entry>)> {
        let snapshot: Vec<(String, Arc<Entry>)> = {
            let map = lock(&self.0.sessions);
            map.iter().map(|(k, e)| (k.clone(), e.clone())).collect()
        };
        snapshot
            .into_iter()
            .filter(|(_, e)| match e.session.try_lock() {
                Ok(g) => g.is_closed(),
                Err(TryLockError::Poisoned(p)) => p.into_inner().is_closed(),
                Err(TryLockError::WouldBlock) => false,
            })
            .collect()
    }

    /// The number of live sessions (sessions that ended on their own are dropped first).
    pub fn sessions(&self) -> usize {
        let closed = self.collect_closed();
        let (n, ended) = {
            let mut map = lock(&self.0.sessions);
            let mut ended = Vec::new();
            for (k, entry) in closed {
                if map.get(&k).is_some_and(|cur| Arc::ptr_eq(cur, &entry)) {
                    if let Some(removed) = map.remove(&k) {
                        ended.push(removed);
                    }
                }
            }
            (map.len(), ended)
        };
        drop(ended); // outside the lock: dropping a session may unpublish
        n
    }

    /// Ends every session, and answers the offers waiting for a publisher 503.
    pub fn close_all(&self) {
        self.0.closed.store(true, Ordering::Release);
        let waiting: Vec<Arc<Waiter>> = lock(&self.0.waiters).drain().map(|(_, w)| w).collect();
        for w in waiting {
            if let Some((d, _)) = self.finish(&w) {
                d.respond(self.error_response(&WhipError::Hub(HubError::Closed)));
            }
        }
        let all: Vec<Arc<Entry>> = lock(&self.0.sessions).drain().map(|(_, e)| e).collect();
        for e in all {
            lock(&e.session).close();
        }
    }

    /// Adds the endpoints to `router`.
    pub fn routes(&self, router: Router) -> Router {
        let c = &self.0.cfg;
        let mut r = router;
        for (prefix, kind) in [
            (c.whip_prefix.clone(), Kind::Whip),
            (c.whep_prefix.clone(), Kind::Whep),
        ] {
            let pattern = format!("{}/*path", prefix.trim_end_matches('/'));
            let me = self.clone();
            r = r.post(&pattern, move |ctx: &mut Context| me.offer(ctx, kind));
            let me = self.clone();
            r = r.options(&pattern, move |ctx: &mut Context| {
                me.preflight(ctx, "POST, OPTIONS");
            });
        }
        let res = format!("{}/:id", c.resource_prefix.trim_end_matches('/'));
        let me = self.clone();
        r = r.delete(&res, move |ctx: &mut Context| me.delete(ctx));
        let me = self.clone();
        r = r.patch(&res, move |ctx: &mut Context| me.patch(ctx));
        let me = self.clone();
        r = r.options(&res, move |ctx: &mut Context| {
            me.preflight(ctx, "PATCH, DELETE, OPTIONS");
        });
        r
    }

    fn cors(&self, mut resp: Response) -> Response {
        if let Some(o) = &self.0.cfg.cors_origin {
            resp = resp
                .header("Access-Control-Allow-Origin", o)
                .header("Access-Control-Expose-Headers", "Location, Link, ETag");
        }
        resp
    }

    fn preflight(&self, ctx: &mut Context, methods: &str) {
        let mut resp = Response::new(204)
            .header("Accept-Post", "application/sdp")
            .header("Allow", methods);
        if self.0.cfg.cors_origin.is_some() {
            resp = resp.header("Access-Control-Allow-Methods", methods).header(
                "Access-Control-Allow-Headers",
                "Authorization, Content-Type, If-Match",
            );
        }
        for l in &self.0.cfg.ice_links {
            resp = resp.header("Link", l);
        }
        let resp = self.cors(resp);
        ctx.respond(resp);
    }

    fn error_response(&self, e: &WhipError) -> Response {
        self.cors(Response::text(e.status(), e.to_string()))
    }

    fn error(&self, ctx: &mut Context, e: &WhipError) {
        let resp = self.error_response(e);
        ctx.respond(resp);
    }

    /// Keeps the session of `answer` and builds its `201 Created`, unless the server was
    /// closed or `max_sessions` is reached. The bound is checked and the entry inserted
    /// under the sessions lock, so concurrent offers cannot oversubscribe it.
    fn created(&self, answer: Answer, auth: Option<String>) -> Result<Response, WhipError> {
        let Answer { sdp, session } = answer;
        let mut session = Some(session);
        let max = self.0.cfg.max_sessions;
        let closed = self.collect_closed();
        let (ended, rejected, made) = {
            let mut map = lock(&self.0.sessions);
            let mut ended = Vec::new();
            for (k, entry) in closed {
                if map.get(&k).is_some_and(|cur| Arc::ptr_eq(cur, &entry)) {
                    if let Some(removed) = map.remove(&k) {
                        ended.push(removed);
                    }
                }
            }
            let rejected = if self.0.closed.load(Ordering::Acquire) {
                Some(HubError::Closed)
            } else if max > 0 && map.len() >= max {
                Some(HubError::Limit)
            } else {
                None
            };
            let made = if rejected.is_none() {
                let id = random_id();
                let location = format!("{}/{id}", self.0.cfg.resource_prefix.trim_end_matches('/'));
                map.insert(
                    id.clone(),
                    Arc::new(Entry {
                        session: Mutex::new(session.take().expect("session")),
                        auth,
                    }),
                );
                Some((id, location))
            } else {
                None
            };
            (ended, rejected, made)
        };
        drop(ended);
        if let Some(e) = rejected {
            if let Some(mut s) = session {
                s.close();
            }
            return Err(WhipError::Hub(e));
        }
        let (id, location) = made.expect("created entry");
        let mut resp = Response::with_body(201, "application/sdp", sdp.into_bytes())
            .header("Location", &location)
            .header("ETag", format!("\"{id}\""));
        for l in &self.0.cfg.ice_links {
            resp = resp.header("Link", l);
        }
        Ok(self.cors(resp))
    }

    /// Holds a WHEP offer for a stream with no publisher until the stream has tracks
    /// ([`WhipConfig::play_wait`]).
    fn wait_for_publisher(&self, ctx: &mut Context, info: OfferInfo) {
        let cfg = &self.0.cfg;
        let auth = credential(ctx);
        let Some(mut d) = ctx.detach() else { return };
        let id = self.0.next_waiter.fetch_add(1, Ordering::Relaxed);
        let w = Arc::new(Waiter {
            id,
            state: Mutex::new(WaitState::default()),
            auth,
        });
        let path = info.path.clone();
        let mut opts = SubscribeOptions::new(info.peer.clone());
        opts.start_wait = Some(cfg.play_wait);
        opts.no_gop_cache = true;
        // A client that goes away frees its place (and its subscription) at once.
        let (srv, weak) = (Arc::downgrade(&self.0), Arc::downgrade(&w));
        d.on_gone(move || {
            if let (Some(srv), Some(w)) = (srv.upgrade(), weak.upgrade()) {
                drop(WhipServer(srv).finish(&w));
            }
        });
        // Store the detached request before making `w` visible in `waiters`, so a concurrent
        // `close_all()` always finds `held` populated and answers it with 503.
        lock(&w.state).held = Some((d, info));
        {
            let mut map = lock(&self.0.waiters);
            let closed = self.0.closed.load(Ordering::Acquire);
            if closed || map.len() >= cfg.max_play_waiters {
                drop(map);
                let held = lock(&w.state).held.take();
                if let Some((d, _)) = held {
                    let e = if closed {
                        HubError::Closed
                    } else {
                        HubError::Limit
                    };
                    d.respond(self.error_response(&WhipError::Hub(e)));
                }
                return;
            }
            map.insert(id, w.clone());
        }
        let sink = WaitSink {
            srv: Arc::downgrade(&self.0),
            waiter: Arc::downgrade(&w),
            fired: false,
        };
        // The stream may go live meanwhile: then the sink hears its tracks right here and
        // hands the answer to the timer thread, which finds the request held.
        match self
            .0
            .hub
            .subscribe_boxed_authorized(&path, Box::new(sink), opts)
        {
            Ok(sub) => {
                let mut st = lock(&w.state);
                if st.held.is_some() {
                    st.sub = Some(sub);
                } else {
                    drop(st);
                    sub.close();
                }
            }
            Err(e) => {
                if let Some((d, _)) = self.finish(&w) {
                    d.respond(self.error_response(&WhipError::Hub(e)));
                }
            }
        }
    }

    /// Takes a waiting offer out of the table: its request (`None` when it was answered
    /// already), its subscription closed.
    fn finish(&self, w: &Arc<Waiter>) -> Option<(Detached, OfferInfo)> {
        lock(&self.0.waiters).remove(&w.id);
        let (held, sub) = {
            let mut st = lock(&w.state);
            (st.held.take(), st.sub.take())
        };
        if let Some(sub) = sub {
            sub.close();
        }
        held
    }

    /// Answers a waiting offer, on the media timer thread: the stream has tracks (`err` is
    /// `None`), or the wait ended.
    fn wake(&self, w: &Arc<Waiter>, err: Option<HubError>) {
        let Some((d, info)) = self.finish(w) else {
            return;
        };
        let result = match err {
            Some(e) => Err(WhipError::Hub(e)),
            None if self.0.closed.load(Ordering::Acquire) => Err(WhipError::Hub(HubError::Closed)),
            None => {
                let max = self.0.cfg.max_sessions;
                if max > 0 && self.sessions() >= max {
                    Err(WhipError::Hub(HubError::Limit))
                } else {
                    self.0.engine.play(&info, &self.0.hub)
                }
            }
        };
        let resp = match result {
            Ok(a) => match self.created(a, w.auth.clone()) {
                Ok(r) => r,
                Err(e) => self.error_response(&e),
            },
            Err(e) => self.error_response(&e),
        };
        d.respond(resp);
    }

    fn offer(&self, ctx: &mut Context, kind: Kind) {
        let ct = ctx
            .header("content-type")
            .unwrap_or("")
            .to_ascii_lowercase();
        if !ct.starts_with("application/sdp") {
            let resp = self.cors(Response::text(415, "offer must be application/sdp"));
            return ctx.respond(resp);
        }
        let path = ctx.param("path").unwrap_or("").trim_matches('/').to_owned();
        if path.is_empty() {
            return self.error(ctx, &WhipError::BadOffer("empty stream path".into()));
        }
        if self.0.closed.load(Ordering::Acquire) {
            return self.error(ctx, &WhipError::Hub(HubError::Closed));
        }
        let max = self.0.cfg.max_sessions;
        if max > 0 && self.sessions() >= max {
            return self.error(ctx, &WhipError::Hub(HubError::Limit));
        }
        let auth = credential(ctx);
        let offer_text = String::from_utf8_lossy(ctx.body()).into_owned();
        let offer = match sdp::Session::parse(&offer_text) {
            Ok(s) if !s.media.is_empty() => s,
            Ok(_) => return self.error(ctx, &WhipError::BadOffer("no media".into())),
            Err(e) => return self.error(ctx, &WhipError::BadOffer(e.to_string())),
        };
        let mut query = ctx.req().query().unwrap_or("").to_owned();
        if query.is_empty() {
            if let Some(t) = ctx.header("authorization").and_then(|h| {
                h.strip_prefix("Bearer ")
                    .or_else(|| h.strip_prefix("bearer "))
            }) {
                query = format!("token={}", t.trim());
            }
        }
        let protocol = if kind == Kind::Whip { "whip" } else { "whep" };
        let info = OfferInfo {
            path: path.clone(),
            peer: PeerInfo::new(protocol, Some(ctx.peer()), query),
            offer_text,
            offer,
        };
        let result = match kind {
            Kind::Whip => match self.0.hub.reserve(&path, info.peer.clone()) {
                Ok(p) => self.0.engine.publish(&info, p),
                Err(e) => Err(WhipError::Hub(e)),
            },
            Kind::Whep => match self.0.hub.authorize_subscribe(&path, &info.peer) {
                Err(e) => Err(WhipError::Hub(e)),
                Ok(()) => {
                    if self.0.hub.stream_info(&path).is_none_or(|s| !s.publishing) {
                        if !self.0.cfg.play_wait.is_zero() {
                            return self.wait_for_publisher(ctx, info);
                        }
                        Err(WhipError::Hub(HubError::NotFound))
                    } else {
                        self.0.engine.play(&info, &self.0.hub)
                    }
                }
            },
        };
        let resp = match result {
            Ok(a) => match self.created(a, auth) {
                Ok(r) => r,
                Err(e) => self.error_response(&e),
            },
            Err(e) => self.error_response(&e),
        };
        ctx.respond(resp);
    }

    fn delete(&self, ctx: &mut Context) {
        let id = ctx.param("id").unwrap_or("").to_owned();
        let entry = {
            let mut map = lock(&self.0.sessions);
            if let Some(e) = map.get(&id) {
                if entry_forbidden(ctx, e) {
                    drop(map);
                    let resp = self.cors(Response::text(403, "forbidden"));
                    return ctx.respond(resp);
                }
                map.remove(&id)
            } else {
                None
            }
        };
        let resp = match entry {
            Some(e) => {
                lock(&e.session).close();
                Response::new(200)
            }
            None => Response::text(404, "no such session"),
        };
        let resp = self.cors(resp);
        ctx.respond(resp);
    }

    fn patch(&self, ctx: &mut Context) {
        let id = ctx.param("id").unwrap_or("").to_owned();
        let ct = ctx
            .header("content-type")
            .unwrap_or("")
            .to_ascii_lowercase();
        if !ct.starts_with("application/trickle-ice-sdpfrag") {
            let resp = self.cors(Response::text(
                415,
                "expected application/trickle-ice-sdpfrag",
            ));
            return ctx.respond(resp);
        }
        let frag = String::from_utf8_lossy(ctx.body()).into_owned();
        let entry = lock(&self.0.sessions).get(&id).cloned();
        let Some(entry) = entry else {
            return self.error(ctx, &WhipError::Hub(HubError::NotFound));
        };
        if entry_forbidden(ctx, &entry) {
            let resp = self.cors(Response::text(403, "forbidden"));
            return ctx.respond(resp);
        }
        let r = lock(&entry.session).trickle(&frag);
        match r {
            Ok(()) => {
                let resp = self.cors(Response::new(204));
                ctx.respond(resp);
            }
            Err(e) => self.error(ctx, &e),
        }
    }
}

/// The effective credential of a WHIP/WHEP request: the URL query, or with no query
/// `token=<Bearer>` from the Authorization header (as the offer passes it to the hub).
fn credential(ctx: &Context) -> Option<String> {
    let mut query = ctx.req().query().unwrap_or("").to_owned();
    if query.is_empty() {
        if let Some(t) = ctx.header("authorization").and_then(|h| {
            h.strip_prefix("Bearer ")
                .or_else(|| h.strip_prefix("bearer "))
        }) {
            query = format!("token={}", t.trim());
        }
    }
    (!query.is_empty()).then_some(query)
}

/// Whether a session operation fails to present the session's offer credential.
fn entry_forbidden(ctx: &Context, e: &Entry) -> bool {
    match &e.auth {
        None => false,
        Some(a) => credential(ctx).as_deref() != Some(a.as_str()),
    }
}

/// Whether `m` is a method the endpoints answer (for routers that dispatch by hand).
pub fn handles(m: &Method) -> bool {
    matches!(
        m,
        Method::Post | Method::Delete | Method::Patch | Method::Options
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpStream,
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    use akio::{Engine, Listener};
    use akio_http::serve;

    use crate::av::{Codec, Track};

    struct Echo {
        closed: Arc<AtomicUsize>,
    }

    struct EchoSession {
        closed: Arc<AtomicUsize>,
        _publisher: Option<Publisher>,
    }

    impl WebRtcSession for EchoSession {
        fn trickle(&mut self, frag: &str) -> Result<(), WhipError> {
            if frag.contains("candidate") {
                Ok(())
            } else {
                Err(WhipError::BadOffer("frag".into()))
            }
        }
        fn close(&mut self) {
            self.closed.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl WebRtcEngine for Echo {
        fn publish(&self, info: &OfferInfo, p: Publisher) -> Result<Answer, WhipError> {
            p.set_tracks(Arc::from(vec![Track::new(Codec::Opus, vec![])]));
            Ok(Answer::new(
                format!("v=0\r\ns=answer-{}\r\n", info.path),
                Box::new(EchoSession {
                    closed: self.closed.clone(),
                    _publisher: Some(p),
                }),
            ))
        }
        fn play(&self, info: &OfferInfo, _hub: &Hub) -> Result<Answer, WhipError> {
            Ok(Answer::new(
                format!("v=0\r\ns=play-{}\r\n", info.path),
                Box::new(EchoSession {
                    closed: self.closed.clone(),
                    _publisher: None,
                }),
            ))
        }
    }

    fn http(addr: std::net::SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match s.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn post(addr: std::net::SocketAddr, path: &str, ct: &str, body: &str) -> String {
        http(
            addr,
            &format!(
                "POST {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Type: {ct}\r\nAuthorization: Bearer abc\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
    }

    const OFFER: &str = "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\n";

    #[test]
    fn whip_whep_http_plumbing() {
        let hub = Hub::default();
        let closed = Arc::new(AtomicUsize::new(0));
        let srv = WhipServer::new(
            hub.clone(),
            Arc::new(Echo {
                closed: closed.clone(),
            }),
            WhipConfig::default(),
        );
        let none = WhipServer::new(
            hub.clone(),
            Arc::new(NoMedia),
            WhipConfig {
                whip_prefix: "/n/whip".into(),
                whep_prefix: "/n/whep".into(),
                resource_prefix: "/n/res".into(),
                ..WhipConfig::default()
            },
        );
        let app = none.routes(srv.routes(Router::new()));
        let engine = Engine::builder()
            .listen(Listener::tcp("127.0.0.1:0".parse().unwrap()).serve(serve(app)))
            .build()
            .unwrap();
        engine.start().unwrap();
        let addr = engine.local_addrs()[0];

        let r = post(addr, "/whip/live/a", "application/sdp", OFFER);
        assert!(r.starts_with("HTTP/1.1 201"), "{r}");
        assert!(r.contains("s=answer-live/a"));
        let loc = r
            .lines()
            .find_map(|l| l.strip_prefix("Location: "))
            .unwrap()
            .trim()
            .to_owned();
        assert!(loc.starts_with("/webrtc/session/"));
        assert!(hub.stream_info("live/a").unwrap().publishing);
        assert_eq!(
            hub.stream_info("live/a").unwrap().publisher.query,
            "token=abc"
        );
        // second publisher: busy
        assert!(post(addr, "/whip/live/a", "application/sdp", OFFER).starts_with("HTTP/1.1 409"));
        // WHEP of a live stream, of a missing one
        assert!(post(addr, "/whep/live/a", "application/sdp", OFFER).starts_with("HTTP/1.1 201"));
        assert!(
            post(addr, "/whep/live/none", "application/sdp", OFFER).starts_with("HTTP/1.1 404")
        );
        // wrong type, bad SDP
        assert!(post(addr, "/whip/live/b", "text/plain", OFFER).starts_with("HTTP/1.1 415"));
        assert!(
            post(addr, "/whip/live/b", "application/sdp", "nonsense").starts_with("HTTP/1.1 400")
        );
        // trickle
        let patch = |frag: &str| {
            http(
                addr,
                &format!(
                    "PATCH {loc} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer abc\r\nContent-Type: application/trickle-ice-sdpfrag\r\nContent-Length: {}\r\n\r\n{frag}",
                    frag.len()
                ),
            )
        };
        assert!(patch("a=candidate:1 1 udp 1 1.2.3.4 5 typ host").starts_with("HTTP/1.1 204"));
        assert!(patch("a=x").starts_with("HTTP/1.1 400"));
        // preflight
        let o = http(
            addr,
            "OPTIONS /whip/live/a HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        );
        assert!(
            o.starts_with("HTTP/1.1 204") && o.contains("Accept-Post: application/sdp"),
            "{o}"
        );
        // delete ends the session and unpublishes
        let d = http(
            addr,
            &format!(
                "DELETE {loc} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer abc\r\n\r\n"
            ),
        );
        assert!(d.starts_with("HTTP/1.1 200"), "{d}");
        assert_eq!(closed.load(Ordering::SeqCst), 1);
        assert!(hub.stream_info("live/a").is_none_or(|s| !s.publishing));
        assert!(
            http(
                addr,
                &format!(
                    "DELETE {loc} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer abc\r\n\r\n"
                )
            )
            .starts_with("HTTP/1.1 404")
        );
        // the placeholder engine
        assert!(post(addr, "/n/whip/live/c", "application/sdp", OFFER).starts_with("HTTP/1.1 501"));
        assert!(hub.stream_info("live/c").is_none());
        assert_eq!(srv.sessions(), 1);
        srv.close_all();
        assert_eq!(srv.sessions(), 0);
        assert!(handles(&Method::Post));
        engine.shutdown();
    }

    /// Sessions are bounded by default (256); at the limit new offers get 503 and a deleted
    /// session frees its slot.
    #[test]
    fn max_sessions_has_a_safe_default_and_answers_503_over_it() {
        assert_eq!(WhipConfig::default().max_sessions, 256);
        let hub = Hub::default();
        let srv = WhipServer::new(
            hub,
            Arc::new(Echo {
                closed: Arc::new(AtomicUsize::new(0)),
            }),
            WhipConfig {
                max_sessions: 2,
                ..WhipConfig::default()
            },
        );
        let engine = Engine::builder()
            .listen(
                Listener::tcp("127.0.0.1:0".parse().unwrap())
                    .serve(serve(srv.routes(Router::new()))),
            )
            .build()
            .unwrap();
        engine.start().unwrap();
        let addr = engine.local_addrs()[0];
        let r = post(addr, "/whip/live/1", "application/sdp", OFFER);
        assert!(r.starts_with("HTTP/1.1 201"), "{r}");
        let loc = r
            .lines()
            .find_map(|l| l.strip_prefix("Location: "))
            .unwrap()
            .trim()
            .to_owned();
        assert!(post(addr, "/whip/live/2", "application/sdp", OFFER).starts_with("HTTP/1.1 201"));
        assert_eq!(srv.sessions(), 2);
        let over = post(addr, "/whip/live/3", "application/sdp", OFFER);
        assert!(over.starts_with("HTTP/1.1 503"), "{over}");
        let d = http(
            addr,
            &format!(
                "DELETE {loc} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer abc\r\n\r\n"
            ),
        );
        assert!(d.starts_with("HTTP/1.1 200"), "{d}");
        assert!(post(addr, "/whip/live/3", "application/sdp", OFFER).starts_with("HTTP/1.1 201"));
        engine.shutdown();
        engine.wait();
    }

    type Served = (
        Engine,
        std::net::SocketAddr,
        WhipServer,
        Hub,
        std::sync::mpsc::Receiver<String>,
    );

    /// A WhipServer with the Echo engine and `cfg`, over a hub whose subscribe hook reports
    /// each WHEP subscription (a waiting offer's) on the returned channel.
    fn waiting_server(cfg: WhipConfig) -> Served {
        let (tx, rx) = std::sync::mpsc::channel();
        let tx = Mutex::new(tx);
        let hub = Hub::new(crate::hub::HubConfig {
            on_subscribe: Some(Arc::new(move |path: &str, info: &PeerInfo| {
                if info.protocol == "whep" {
                    let _ = lock(&tx).send(path.to_owned());
                }
                Ok(())
            })),
            ..crate::hub::HubConfig::default()
        });
        let srv = WhipServer::new(
            hub.clone(),
            Arc::new(Echo {
                closed: Arc::new(AtomicUsize::new(0)),
            }),
            cfg,
        );
        let engine = Engine::builder()
            .listen(
                Listener::tcp("127.0.0.1:0".parse().unwrap())
                    .serve(serve(srv.routes(Router::new()))),
            )
            .build()
            .unwrap();
        engine.start().unwrap();
        let addr = engine.local_addrs()[0];
        (engine, addr, srv, hub, rx)
    }

    fn waiting(play_wait: Duration, max: usize) -> WhipConfig {
        WhipConfig {
            play_wait,
            max_play_waiters: max,
            ..WhipConfig::default()
        }
    }

    fn tracks() -> Tracks {
        Arc::from(vec![Track::new(Codec::Opus, vec![])])
    }

    const RECV: Duration = Duration::from_secs(5);

    fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
        let end = std::time::Instant::now() + RECV;
        while !f() {
            assert!(
                std::time::Instant::now() < end,
                "timed out waiting for {what}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// With `play_wait`, a WHEP offer for a stream with no publisher is held and answered
    /// 201 once a publisher brings tracks; the waiting subscription is gone afterwards.
    #[test]
    fn whep_offer_waits_for_a_publisher() {
        let d = WhipConfig::default();
        assert_eq!(d.play_wait, Duration::ZERO);
        assert_eq!(d.max_play_waiters, DEFAULT_MAX_PLAY_WAITERS);
        assert_eq!(DEFAULT_MAX_PLAY_WAITERS, 1024);
        let (engine, addr, srv, hub, rx) = waiting_server(waiting(Duration::from_secs(10), 4));
        let viewer =
            std::thread::spawn(move || post(addr, "/whep/live/w", "application/sdp", OFFER));
        assert_eq!(rx.recv_timeout(RECV).unwrap(), "live/w");
        wait_for("the waiter to be registered", || srv.play_waiters() == 1);
        assert_eq!(srv.sessions(), 0);
        let publisher = hub
            .publish("live/w", tracks(), PeerInfo::default())
            .unwrap();
        let r = viewer.join().unwrap();
        assert!(r.starts_with("HTTP/1.1 201"), "{r}");
        assert!(
            r.contains("s=play-live/w") && r.contains("Location: "),
            "{r}"
        );
        assert_eq!(srv.play_waiters(), 0);
        assert_eq!(srv.sessions(), 1);
        assert_eq!(hub.stream_info("live/w").unwrap().subscribers, 0);
        // A live stream is answered at once, as without the wait.
        assert!(post(addr, "/whep/live/w", "application/sdp", OFFER).starts_with("HTTP/1.1 201"));
        drop(publisher);
        engine.shutdown();
        engine.wait();
    }

    /// Without a publisher in time the held offer is answered 404; with a zero wait (the
    /// default) at once, without subscribing.
    #[test]
    fn whep_wait_expires_with_404() {
        let (engine, addr, srv, hub, rx) = waiting_server(waiting(Duration::from_millis(50), 4));
        let r = post(addr, "/whep/live/none", "application/sdp", OFFER);
        assert!(r.starts_with("HTTP/1.1 404"), "{r}");
        assert_eq!(rx.try_recv().unwrap(), "live/none");
        assert_eq!(srv.play_waiters(), 0);
        assert!(
            hub.stream_info("live/none")
                .is_none_or(|s| s.subscribers == 0)
        );
        engine.shutdown();
        engine.wait();

        let (engine, addr, srv, _hub, rx) = waiting_server(waiting(Duration::ZERO, 4));
        let r = post(addr, "/whep/live/none", "application/sdp", OFFER);
        assert!(r.starts_with("HTTP/1.1 404"), "{r}");
        // The hook is asked before the stream state is checked, even though none waits.
        assert_eq!(rx.try_recv().unwrap(), "live/none");
        assert_eq!(srv.play_waiters(), 0);
        engine.shutdown();
        engine.wait();
    }

    /// At most `max_play_waiters` offers wait: under and at the bound they are held, past it
    /// answered 503, and an answered offer frees its place; `close_all` answers the waiting
    /// ones 503; 0 lets none wait.
    #[test]
    fn play_waiters_are_bounded_with_503() {
        let (engine, addr, srv, hub, rx) = waiting_server(waiting(Duration::from_secs(10), 2));
        let a = std::thread::spawn(move || post(addr, "/whep/live/a", "application/sdp", OFFER));
        assert_eq!(rx.recv_timeout(RECV).unwrap(), "live/a");
        let b = std::thread::spawn(move || post(addr, "/whep/live/b", "application/sdp", OFFER));
        assert_eq!(rx.recv_timeout(RECV).unwrap(), "live/b");
        wait_for("both waiters to be registered", || srv.play_waiters() == 2);
        let over = post(addr, "/whep/live/c", "application/sdp", OFFER);
        assert!(over.starts_with("HTTP/1.1 503"), "{over}");
        // The authorization check ran before the waiter bound refused it.
        assert_eq!(rx.recv_timeout(RECV).unwrap(), "live/c");
        assert_eq!(srv.play_waiters(), 2);
        let pa = hub
            .publish("live/a", tracks(), PeerInfo::default())
            .unwrap();
        let ra = a.join().unwrap();
        assert!(ra.starts_with("HTTP/1.1 201"), "{ra}");
        let c = std::thread::spawn(move || post(addr, "/whep/live/c", "application/sdp", OFFER));
        assert_eq!(rx.recv_timeout(RECV).unwrap(), "live/c");
        wait_for("the replacement waiter", || srv.play_waiters() == 2);
        srv.close_all();
        assert_eq!(srv.play_waiters(), 0);
        let rb = b.join().unwrap();
        assert!(rb.starts_with("HTTP/1.1 503"), "{rb}");
        let rc = c.join().unwrap();
        assert!(rc.starts_with("HTTP/1.1 503"), "{rc}");
        drop(pa);
        engine.shutdown();
        engine.wait();

        let (engine, addr, srv, _hub, _rx) = waiting_server(waiting(Duration::from_secs(10), 0));
        let r = post(addr, "/whep/live/a", "application/sdp", OFFER);
        assert!(r.starts_with("HTTP/1.1 503"), "{r}");
        assert_eq!(srv.play_waiters(), 0);
        engine.shutdown();
        engine.wait();
    }

    /// WHEP asks the hub's subscribe hook before looking at a path's liveness or creating a
    /// session, so an unauthorized client sees 403 for live and missing paths alike.
    #[test]
    fn whep_authorizes_before_stream_lookup_or_session() {
        let hc = crate::hub::HubConfig {
            on_subscribe: Some(Arc::new(|_, _| Err("denied".into()))),
            ..Default::default()
        };
        let hub = Hub::new(hc);
        let closed = Arc::new(AtomicUsize::new(0));
        let srv = WhipServer::new(
            hub.clone(),
            Arc::new(Echo { closed }),
            WhipConfig::default(),
        );
        let engine = Engine::builder()
            .listen(
                Listener::tcp("127.0.0.1:0".parse().unwrap())
                    .serve(serve(srv.routes(Router::new()))),
            )
            .build()
            .unwrap();
        engine.start().unwrap();
        let addr = engine.local_addrs()[0];
        let r = post(addr, "/whep/live/private", "application/sdp", OFFER);
        assert!(r.starts_with("HTTP/1.1 403"), "{r}");
        let _p = hub
            .publish("live/private", tracks(), PeerInfo::default())
            .unwrap();
        let r = post(addr, "/whep/live/private", "application/sdp", OFFER);
        assert!(r.starts_with("HTTP/1.1 403"), "{r}");
        assert_eq!(srv.sessions(), 0);
        engine.shutdown();
        engine.wait();
    }

    /// DELETE and PATCH need the credential the offer was authorized with; without it the
    /// session (and its publisher) stays live.
    #[test]
    fn session_resources_require_the_offer_credential() {
        let hub = Hub::default();
        let closed = Arc::new(AtomicUsize::new(0));
        let srv = WhipServer::new(
            hub.clone(),
            Arc::new(Echo {
                closed: closed.clone(),
            }),
            WhipConfig::default(),
        );
        let engine = Engine::builder()
            .listen(
                Listener::tcp("127.0.0.1:0".parse().unwrap())
                    .serve(serve(srv.routes(Router::new()))),
            )
            .build()
            .unwrap();
        engine.start().unwrap();
        let addr = engine.local_addrs()[0];
        let r = post(addr, "/whip/live/sec", "application/sdp", OFFER);
        assert!(r.starts_with("HTTP/1.1 201"), "{r}");
        let loc = r
            .lines()
            .find_map(|l| l.strip_prefix("Location: "))
            .unwrap()
            .trim()
            .to_owned();
        const FRAG: &str = "a=candidate:1 1 udp 1 1.2.3.4 5 typ host";
        let patch = |auth: &str| {
            http(
                addr,
                &format!(
                    "PATCH {loc} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{auth}Content-Type: application/trickle-ice-sdpfrag\r\nContent-Length: {}\r\n\r\n{FRAG}",
                    FRAG.len()
                ),
            )
        };
        assert!(patch("").starts_with("HTTP/1.1 403"));
        assert!(patch("Authorization: Bearer other\r\n").starts_with("HTTP/1.1 403"));
        assert!(patch("Authorization: Bearer abc\r\n").starts_with("HTTP/1.1 204"));
        let delete = |auth: &str| {
            http(
                addr,
                &format!("DELETE {loc} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{auth}\r\n"),
            )
        };
        assert!(delete("").starts_with("HTTP/1.1 403"));
        assert_eq!(srv.sessions(), 1);
        assert!(hub.stream_info("live/sec").unwrap().publishing);
        assert!(delete("Authorization: Bearer other\r\n").starts_with("HTTP/1.1 403"));
        assert!(delete("Authorization: Bearer abc\r\n").starts_with("HTTP/1.1 200"));
        assert_eq!(srv.sessions(), 0);
        assert_eq!(closed.load(Ordering::SeqCst), 1);
        engine.shutdown();
        engine.wait();
    }

    /// Session creation refuses a closed server and enforces max_sessions under its lock,
    /// closing the session it rejects.
    #[test]
    fn created_enforces_closed_and_max_sessions() {
        let closed = Arc::new(AtomicUsize::new(0));
        let srv = WhipServer::new(
            Hub::default(),
            Arc::new(Echo {
                closed: closed.clone(),
            }),
            WhipConfig {
                max_sessions: 1,
                ..WhipConfig::default()
            },
        );
        let answer = || {
            Answer::new(
                "s=answer",
                Box::new(EchoSession {
                    closed: closed.clone(),
                    _publisher: None,
                }),
            )
        };
        assert!(srv.created(answer(), None).is_ok());
        assert!(matches!(
            srv.created(answer(), None),
            Err(WhipError::Hub(HubError::Limit))
        ));
        assert_eq!(closed.load(Ordering::SeqCst), 1);
        assert_eq!(srv.sessions(), 1);
        srv.close_all();
        assert_eq!(closed.load(Ordering::SeqCst), 2);
        assert!(matches!(
            srv.created(answer(), None),
            Err(WhipError::Hub(HubError::Closed))
        ));
        assert_eq!(closed.load(Ordering::SeqCst), 3);
        assert_eq!(srv.sessions(), 0);
    }

    /// A client that hangs up while its offer waits frees its place and its subscription.
    #[test]
    fn a_waiting_client_that_goes_frees_its_place() {
        let (engine, addr, srv, hub, rx) = waiting_server(waiting(Duration::from_secs(30), 4));
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(
            format!(
                "POST /whep/live/g HTTP/1.1\r\nHost: x\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{OFFER}",
                OFFER.len()
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(rx.recv_timeout(RECV).unwrap(), "live/g");
        drop(s);
        // The server exposes no event for this: look until a deadline.
        let end = std::time::Instant::now() + Duration::from_secs(10);
        while srv.play_waiters() != 0 {
            assert!(std::time::Instant::now() < end, "the waiter stayed");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(hub.stream_info("live/g").is_none_or(|s| s.subscribers == 0));
        engine.shutdown();
        engine.wait();
    }

    /// A slow `WebRtcSession::trickle` callback must not hold the server-wide session table lock
    /// or block `sessions()`, new offers, or operations on other sessions.
    #[test]
    fn trickle_does_not_hold_session_table_lock() {
        use std::sync::mpsc;

        struct BlockingSession {
            entered: Option<mpsc::Sender<()>>,
            release: Arc<(Mutex<bool>, std::sync::Condvar)>,
        }
        impl WebRtcSession for BlockingSession {
            fn trickle(&mut self, _frag: &str) -> Result<(), WhipError> {
                if let Some(tx) = self.entered.take() {
                    let _ = tx.send(());
                }
                let (m, cv) = &*self.release;
                let mut g = m.lock().unwrap();
                while !*g {
                    g = cv.wait(g).unwrap();
                }
                Ok(())
            }
            fn close(&mut self) {}
        }

        struct BlockingEngine {
            entered: Mutex<Option<mpsc::Sender<()>>>,
            release: Arc<(Mutex<bool>, std::sync::Condvar)>,
        }
        impl WebRtcEngine for BlockingEngine {
            fn publish(&self, info: &OfferInfo, p: Publisher) -> Result<Answer, WhipError> {
                p.set_tracks(Arc::from(vec![Track::new(Codec::Opus, vec![])]));
                let session: Box<dyn WebRtcSession> = if info.path == "live/slow" {
                    Box::new(BlockingSession {
                        entered: self.entered.lock().unwrap().take(),
                        release: self.release.clone(),
                    })
                } else {
                    Box::new(EchoSession {
                        closed: Arc::new(AtomicUsize::new(0)),
                        _publisher: Some(p),
                    })
                };
                Ok(Answer::new("v=0\r\ns=ok\r\n", session))
            }
            fn play(&self, _info: &OfferInfo, _hub: &Hub) -> Result<Answer, WhipError> {
                Err(WhipError::Unsupported)
            }
        }

        let (tx, rx) = mpsc::channel();
        let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let hub = Hub::default();
        let srv = WhipServer::new(
            hub,
            Arc::new(BlockingEngine {
                entered: Mutex::new(Some(tx)),
                release: release.clone(),
            }),
            WhipConfig::default(),
        );
        let engine = Engine::builder()
            .io_threads(4)
            .listen(
                Listener::tcp("127.0.0.1:0".parse().unwrap())
                    .serve(serve(srv.routes(Router::new()))),
            )
            .build()
            .unwrap();
        engine.start().unwrap();
        let addr = engine.local_addrs()[0];

        let r1 = post(addr, "/whip/live/slow", "application/sdp", OFFER);
        assert!(r1.starts_with("HTTP/1.1 201"), "{r1}");
        let loc1 = r1
            .lines()
            .find_map(|l| l.strip_prefix("Location: "))
            .unwrap()
            .trim()
            .to_owned();

        // Start a PATCH on session 1 that blocks inside trickle().
        let patch_thread = std::thread::spawn(move || {
            http(
                addr,
                &format!(
                    "PATCH {loc1} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer abc\r\nContent-Type: application/trickle-ice-sdpfrag\r\nContent-Length: 9\r\n\r\ncandidate"
                ),
            )
        });
        rx.recv_timeout(Duration::from_secs(5))
            .expect("trickle entered");

        // While session 1 is blocked inside trickle(), sessions(), creating session 2, patching
        // session 2 and deleting session 2 must all proceed without blocking.
        assert_eq!(srv.sessions(), 1);
        let r2 = post(addr, "/whip/live/fast", "application/sdp", OFFER);
        assert!(r2.starts_with("HTTP/1.1 201"), "{r2}");
        let loc2 = r2
            .lines()
            .find_map(|l| l.strip_prefix("Location: "))
            .unwrap()
            .trim()
            .to_owned();
        let p2 = http(
            addr,
            &format!(
                "PATCH {loc2} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer abc\r\nContent-Type: application/trickle-ice-sdpfrag\r\nContent-Length: 9\r\n\r\ncandidate"
            ),
        );
        assert!(p2.starts_with("HTTP/1.1 204"), "{p2}");
        let d2 = http(
            addr,
            &format!(
                "DELETE {loc2} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer abc\r\n\r\n"
            ),
        );
        assert!(d2.starts_with("HTTP/1.1 200"), "{d2}");

        // Unblock session 1's trickle and finish cleanly.
        {
            let (m, cv) = &*release;
            *m.lock().unwrap() = true;
            cv.notify_all();
        }
        let p1 = patch_thread.join().unwrap();
        assert!(p1.starts_with("HTTP/1.1 204"), "{p1}");
        engine.shutdown();
        engine.wait();
    }
}
