//! One torrent's state and protocol logic: peers, the piece picker (rarest first, pieces in
//! progress first, random first pieces, endgame), request pipelining, choking, metadata
//! exchange, PEX, v2 piece layers (hash requests both ways), web seeds, rate and seed limits,
//! verification and storage through the logical pool.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

use akio_core::ConnInner;
use akio_pool::Pool;

use super::limits::{ConnSlot, DialSlot, Gate};
use super::rate::{Bucket, GlobalRates};
use super::resume::{self, ResumeData};
use super::storage::Storage;
use super::webseed::{self, Fetch, MAX_WEB_SEEDS};
use super::{
    ClientInner, FilePriority, PeerInfo, PeerSource, RateLimits, SeedLimits, TorrentEvent,
    TorrentLimits, TorrentStats, TorrentStatus, TrackerState, WebSeedState,
};
use crate::merkle::{self, Hash, MerkleTree};
use crate::metainfo::{Info, InfoHash, InfoHashV2, MetaInfo, PieceLayers, sha1};
use crate::mse::Rc4;
use crate::port::UtpStream;
use crate::wire::{
    BLOCK_SIZE, Bitfield, ExtendedHandshake, Handshake, HashRequest, METADATA_PIECE, Message,
    MetadataMsg, PeerId, Pex, allowed_fast_set,
};

/// Our extended message IDs.
pub(crate) const UT_METADATA: u8 = 1;
pub(crate) const UT_PEX: u8 = 2;
const PIPELINE: usize = 64;
const MAX_SERVING: usize = 512;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const SNUB: Duration = Duration::from_secs(60);
const KEEPALIVE: Duration = Duration::from_secs(90);
const PEER_TIMEOUT: Duration = Duration::from_secs(240);
const CHOKE_INTERVAL: Duration = Duration::from_secs(10);
const OPTIMISTIC_INTERVAL: Duration = Duration::from_secs(30);
const PEX_INTERVAL: Duration = Duration::from_secs(60);
const META_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_METADATA: u32 = 16 << 20;
const RANDOM_FIRST: usize = 4;
const ALLOWED_FAST: usize = 10;
/// Piece-layer hashes asked for in one hash request (libtorrent's chunk).
const LAYER_CHUNK: u64 = 512;
const HASH_TIMEOUT: Duration = Duration::from_secs(10);
/// Hash requests in flight to one peer.
const MAX_HASH_ASKED: usize = 4;
/// Block-layer hash requests of one peer being served (each reads a piece).
const MAX_HASH_SERVING: usize = 8;
/// Most hashes one HashRequest is answered with (and the chunk the client itself asks for).
const MAX_SERVED_HASHES: u32 = 512;
/// Unique tracker URLs kept for a torrent (a hybrid doubles this, one slot per hash).
const MAX_TRACKERS: usize = 16;
/// Merkle trees kept to answer hash requests.
const MAX_TREES: usize = 64;
const WEB_SEED_BACKOFF_MAX: Duration = Duration::from_secs(600);
/// Pieces failing their hash check a peer may have sent blocks of, with others, before its
/// address is banned (one it sent alone bans it at once).
const HASH_STRIKES: u8 = 3;
/// Addresses kept banned or with strikes, per torrent: past it the oldest entries go.
const MAX_BANNED: usize = 1024;
/// A piece's rank: one a read waits for, then one in a reader's readahead (both taken in
/// order), then high, normal and skipped files' pieces.
const RANK_URGENT: u8 = 4;
const RANK_WINDOW: u8 = 3;
/// Most reads waiting for their pieces in a torrent.
const MAX_WAITERS: usize = 1024;

/// Resume data without file stamps, the storage to stamp them from, and its generation.
pub(crate) type ResumeSnapshot = (ResumeData, Option<Arc<dyn Storage>>, u64);

/// Makes a torrent's storage once its info dictionary is known.
pub(crate) type StorageFactory = Box<dyn FnOnce(&Info) -> Arc<dyn Storage> + Send>;

/// How a peer is reached.
#[derive(Clone)]
pub(crate) enum Link {
    Tcp(Arc<ConnInner>),
    Utp(UtpStream),
}

impl Link {
    pub(crate) fn write(&self, data: Vec<u8>) {
        match self {
            Link::Tcp(c) => {
                let _ = c.send_owned(data);
            }
            Link::Utp(s) => {
                let _ = s.write(&data);
            }
        }
    }

    pub(crate) fn close(&self) {
        match self {
            Link::Tcp(c) => c.close_after_send(),
            Link::Utp(s) => s.close(),
        }
    }

    pub(crate) fn abort(&self) {
        match self {
            Link::Tcp(c) => c.close(),
            Link::Utp(s) => s.abort(),
        }
    }

    fn is_utp(&self) -> bool {
        matches!(self, Link::Utp(_))
    }

    /// Sets the TCP connection's idle timeout (uTP has its own idle handling).
    pub(crate) fn set_idle_timeout(&self, timeout: Option<Duration>) {
        if let Link::Tcp(c) = self {
            let _ = c.set_idle_timeout(timeout);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Req {
    index: u32,
    begin: u32,
    length: u32,
}

pub(crate) struct Peer {
    addr: SocketAddr,
    link: Link,
    enc: Option<Rc4>,
    id: PeerId,
    outgoing: bool,
    encrypted: bool,
    ext: bool,
    fast: bool,
    dht: bool,
    am_choking: bool,
    am_interested: bool,
    peer_choking: bool,
    peer_interested: bool,
    v2: bool,
    hash_asked: usize,
    hash_serving: usize,
    hash_rejects: u32,
    have: Bitfield,
    /// A bitfield, have-all or haves that arrived before the info dictionary.
    early_bits: Option<Vec<u8>>,
    early_all: bool,
    early_haves: Vec<u32>,
    ut_metadata: u8,
    ut_pex: u8,
    metadata_size: Option<u32>,
    listen_port: Option<u16>,
    client_name: Option<String>,
    reqq: usize,
    requests: Vec<(Req, Instant)>,
    serving: HashSet<Req>,
    /// Metadata pieces queued or being served (counts against [`MAX_SERVING`]).
    meta_serving: HashSet<u32>,
    allowed_fast: HashSet<u32>,
    dl_round: u64,
    ul_round: u64,
    downloaded: u64,
    uploaded: u64,
    last_recv: Instant,
    last_sent: Instant,
    last_piece: Instant,
    pex_sent: HashSet<SocketAddr>,
    last_pex: Instant,
    unchoked_at: Instant,
    /// Its place in the client's connections, given back when it is dropped.
    _slot: ConnSlot,
}

impl Peer {
    fn send(&mut self, m: &Message) {
        let mut b = m.encode();
        if let Some(e) = &mut self.enc {
            e.apply(&mut b);
        }
        self.link.write(b);
        self.last_sent = Instant::now();
    }

    /// The address it accepts connections at.
    fn listen_addr(&self) -> SocketAddr {
        if self.outgoing {
            self.addr
        } else {
            SocketAddr::new(self.addr.ip(), self.listen_port.unwrap_or(0))
        }
    }
}

#[derive(Debug, Default)]
struct PieceDl {
    /// 0 = to request, 1 = requested, 2 = received.
    blocks: Vec<u8>,
    req_count: Vec<u8>,
    buf: Vec<u8>,
    received: usize,
    contributors: HashSet<IpAddr>,
}

#[derive(Debug)]
struct MetaDl {
    size: u32,
    pieces: Vec<Option<Vec<u8>>>,
    asked: HashMap<u32, (u64, Instant)>,
    /// The address each accepted piece came from, for blaming its sender on a hash failure.
    sources: Vec<Option<IpAddr>>,
}

/// A request waiting for the upload budget: a piece block or a metadata piece.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UploadTask {
    Block(Req),
    Metadata(u32),
}

/// A piece layer being fetched with hash requests, 512 hashes at a time.
#[derive(Debug)]
struct LayerDl {
    root: Hash,
    file: usize,
    file_len: u64,
    pieces: u64,
    /// The chunks' hashes once proven.
    chunks: Vec<Option<Vec<Hash>>>,
    /// Chunk -> (peer, request, sent).
    asked: HashMap<usize, (u64, HashRequest, Instant)>,
}

#[derive(Debug)]
struct WebSeed {
    url: String,
    piece: Option<u32>,
    fails: u32,
    next_try: Instant,
    last_error: Option<String>,
    downloaded: u64,
}

impl WebSeed {
    fn new(url: String, now: Instant) -> WebSeed {
        WebSeed {
            url,
            piece: None,
            fails: 0,
            next_try: now,
            last_error: None,
            downloaded: 0,
        }
    }
}

#[derive(Debug, Clone)]
struct Known {
    failures: u32,
    next_try: Instant,
    connected: bool,
    connecting: Option<Instant>,
    plaintext: bool,
    no_utp: bool,
    banned: bool,
    source: PeerSource,
}

/// A dial the torrent asks for (done after its lock is released).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Dial {
    pub(crate) addr: SocketAddr,
    pub(crate) utp: bool,
    pub(crate) mse: bool,
}

/// Effects gathered under the torrent's lock, carried out after it is released.
#[derive(Default)]
pub(crate) struct Cx {
    pub(crate) events: Vec<TorrentEvent>,
    pub(crate) dials: Vec<(Dial, DialSlot)>,
    pub(crate) dht_ping: Vec<SocketAddr>,
    pub(crate) announce: Option<crate::tracker::Event>,
    pub(crate) close: Vec<Link>,
    pub(crate) web: Vec<Fetch>,
    pub(crate) aliases: Vec<InfoHash>,
    /// Run after the lock is released (a reader's callback the pool refused).
    pub(crate) later: Vec<Box<dyn FnOnce() + Send>>,
}

/// What a reader's read is told.
pub(crate) type ReadDone = Box<dyn FnOnce(std::io::Result<Vec<u8>>) + Send>;

/// A read waiting for its pieces.
struct Waiter {
    /// Its pieces, `first..end`.
    first: u32,
    end: u32,
    /// Bytes in the torrent's data.
    off: u64,
    len: usize,
    done: ReadDone,
}

#[derive(Debug, Clone)]
pub(crate) struct TrackerSlot {
    pub(crate) url: String,
    /// The hash announced (a hybrid torrent has a slot per hash).
    pub(crate) info_hash: InfoHash,
    pub(crate) next: Instant,
    pub(crate) interval: Duration,
    pub(crate) fails: u32,
    pub(crate) busy: bool,
    pub(crate) started: bool,
    pub(crate) last_error: Option<String>,
    pub(crate) peers: usize,
    /// The last announce answered or failed.
    pub(crate) last: Option<Instant>,
    pub(crate) announces: u64,
    pub(crate) seeders: Option<u32>,
    pub(crate) leechers: Option<u32>,
}

impl TrackerSlot {
    pub(crate) fn new(url: String, info_hash: InfoHash, now: Instant) -> TrackerSlot {
        TrackerSlot {
            url,
            info_hash,
            next: now,
            interval: Duration::from_secs(1800),
            fails: 0,
            busy: false,
            started: false,
            last_error: None,
            peers: 0,
            last: None,
            announces: 0,
            seeders: None,
            leechers: None,
        }
    }
}

pub(crate) struct TorrentState {
    pub(crate) me: Weak<TorrentShared>,
    pub(crate) info_hash: InfoHash,
    /// Every hash the torrent goes by: the key first, then a hybrid's truncated v2 hash.
    pub(crate) hashes: Vec<InfoHash>,
    pub(crate) info_hash_v2: Option<InfoHashV2>,
    pub(crate) layers: PieceLayers,
    layer_dl: HashMap<Hash, LayerDl>,
    trees: HashMap<Hash, Arc<MerkleTree>>,
    /// Pieces that cannot be checked yet (a v2 piece layer is missing); empty when none.
    blocked: Bitfield,
    web_seeds: Vec<WebSeed>,
    /// Pieces from web seeds being checked -> the seed.
    ws_verifying: HashMap<u32, String>,
    up: Bucket,
    down: Bucket,
    rates: Arc<GlobalRates>,
    upload_wait: VecDeque<(u64, UploadTask)>,
    pub(crate) seed_limits: SeedLimits,
    seeding_since: Option<Instant>,
    seeding_before: Duration,
    pub(crate) last_lsd: Option<Instant>,
    pub(crate) lsd_now: bool,
    pub(crate) lsd_wanted: bool,
    web_wanted: bool,
    pub(crate) name: Option<String>,
    pub(crate) info: Option<Arc<Info>>,
    pub(crate) private: bool,
    pub(crate) storage: Option<Arc<dyn Storage>>,
    storage_factory: Option<StorageFactory>,
    pub(crate) pool: Arc<Pool>,
    pub(crate) status: TorrentStatus,
    seed_mode: bool,
    have: Bitfield,
    availability: Vec<u16>,
    downloading: HashMap<u32, PieceDl>,
    verifying: HashSet<u32>,
    peers: HashMap<u64, Peer>,
    next_key: u64,
    known: HashMap<SocketAddr, Known>,
    meta: Option<MetaDl>,
    pub(crate) trackers: Vec<TrackerSlot>,
    pub(crate) url_list: Vec<String>,
    pub(crate) downloaded: u64,
    pub(crate) uploaded: u64,
    hash_fails: u64,
    /// Addresses that sent pieces failing their hash check (strikes, then a ban), bounded
    /// by [`MAX_BANNED`]: insertion order, for evicting the oldest.
    strikes: HashMap<IpAddr, u8>,
    strike_order: VecDeque<IpAddr>,
    last_choke: Instant,
    last_optimistic: Instant,
    optimistic: Option<u64>,
    pub(crate) completed_in_session: bool,
    pub(crate) last_dht: Option<Instant>,
    pub(crate) our_id: PeerId,
    pub(crate) listen_port: u16,
    /// The torrent's own bounds; `None` follows the client's.
    own_max_peers: Option<usize>,
    own_upload_slots: Option<usize>,
    pub(crate) gate: Arc<Gate>,
    pub(crate) use_utp: bool,
    pub(crate) mse: crate::mse::Policy,
    pub(crate) pex: bool,
    /// Resume data waiting for the check (ADR-033).
    resume: Option<ResumeData>,
    /// A hash check of the storage is running (resume data must not be saved meanwhile).
    checking: bool,
    /// Pieces read back from storage and hash-checked by start-up checks.
    pieces_checked: u64,
    /// Totals of earlier sessions, from resume data.
    prior_uploaded: u64,
    prior_downloaded: u64,
    /// File priorities as set (applied once the info dictionary is known).
    file_prio: Vec<FilePriority>,
    /// Each piece's rank from its files (0 skipped, 1 normal, 2 high); empty: all normal.
    piece_rank: Vec<u8>,
    /// Wanted pieces are picked in order (of each rank) instead of rarest first.
    sequential: bool,
    /// Pieces reads wait for, with how many reads wait for each.
    urgent: HashMap<u32, u32>,
    /// Each reader's readahead, pieces `start..end`.
    windows: HashMap<u64, (u32, u32)>,
    waiters: Vec<Waiter>,
    next_reader: u64,
    /// Bumped by every change resume data records; `saved_gen` is the one last saved.
    pub(crate) resume_gen: u64,
    pub(crate) saved_gen: u64,
    pub(crate) saved_stats: (u64, u64),
    pub(crate) last_save: Instant,
    /// Save as soon as no write is in flight (after a pause or a check).
    pub(crate) save_now: Option<Instant>,
}

pub(crate) struct TorrentShared {
    pub(crate) info_hash: InfoHash,
    pub(crate) client: Weak<ClientInner>,
    pub(crate) st: Mutex<TorrentState>,
    pub(crate) cv: Condvar,
    /// Held while resume data is written.
    pub(crate) save_lock: Mutex<()>,
    /// A save job is queued on the pool.
    pub(crate) save_queued: AtomicBool,
    /// Removed from the client: its resume file is gone and stays gone.
    pub(crate) removed: AtomicBool,
}

/// Settings a torrent starts with.
pub(crate) struct NewTorrent {
    pub(crate) info_hash: InfoHash,
    pub(crate) info_hash_v2: Option<InfoHashV2>,
    pub(crate) name: Option<String>,
    pub(crate) info: Option<Info>,
    pub(crate) layers: PieceLayers,
    pub(crate) rate_limits: RateLimits,
    pub(crate) seed_limits: SeedLimits,
    pub(crate) trackers: Vec<Vec<String>>,
    pub(crate) url_list: Vec<String>,
    pub(crate) peers: Vec<SocketAddr>,
    pub(crate) storage: Option<Arc<dyn Storage>>,
    pub(crate) storage_factory: StorageFactory,
    pub(crate) paused: bool,
    pub(crate) seed: bool,
    pub(crate) sequential: bool,
    /// Resume data that fits the torrent, or why it was refused.
    pub(crate) resume: Option<Result<ResumeData, String>>,
}

impl TorrentShared {
    pub(crate) fn new(client: &Arc<ClientInner>, n: NewTorrent) -> Arc<TorrentShared> {
        let cfg = &client.cfg;
        let now = Instant::now();
        let mut hashes = vec![n.info_hash];
        if let Some(v2) = n.info_hash_v2 {
            if v2.truncated() != n.info_hash {
                hashes.push(v2.truncated());
            }
        }
        // Tracker URLs are untrusted torrent/magnet input: keep a small, deduplicated set.
        let mut tracker_urls: Vec<String> = Vec::new();
        for u in n.trackers.iter().flatten() {
            if tracker_urls.len() >= MAX_TRACKERS {
                break;
            }
            if !tracker_urls.contains(u) {
                tracker_urls.push(u.clone());
            }
        }
        let slots = |hashes: &[InfoHash]| -> Vec<TrackerSlot> {
            hashes
                .iter()
                .flat_map(|h| {
                    tracker_urls
                        .iter()
                        .map(move |u| TrackerSlot::new(u.clone(), *h, now))
                })
                .collect()
        };
        let trackers = slots(&hashes);
        let mut web_seeds: Vec<WebSeed> = Vec::new();
        for u in &n.url_list {
            if web_seeds.len() < MAX_WEB_SEEDS && !web_seeds.iter().any(|w| w.url == *u) {
                web_seeds.push(WebSeed::new(u.clone(), now));
            }
        }
        let url_list: Vec<String> = web_seeds.iter().map(|w| w.url.clone()).collect();
        let ts = Arc::new_cyclic(|me| TorrentShared {
            info_hash: n.info_hash,
            client: Arc::downgrade(client),
            cv: Condvar::new(),
            save_lock: Mutex::new(()),
            save_queued: AtomicBool::new(false),
            removed: AtomicBool::new(false),
            st: Mutex::new(TorrentState {
                me: me.clone(),
                info_hash: n.info_hash,
                hashes,
                info_hash_v2: n.info_hash_v2,
                layers: n.layers,
                layer_dl: HashMap::new(),
                trees: HashMap::new(),
                blocked: Bitfield::new(0),
                web_seeds,
                ws_verifying: HashMap::new(),
                up: Bucket::new(n.rate_limits.upload),
                down: Bucket::new(n.rate_limits.download),
                rates: client.rates.clone(),
                upload_wait: VecDeque::new(),
                seed_limits: n.seed_limits,
                seeding_since: None,
                seeding_before: Duration::ZERO,
                last_lsd: None,
                lsd_now: true,
                lsd_wanted: cfg.lsd,
                web_wanted: cfg.web_seeds,
                name: n.name,
                info: None,
                private: false,
                storage: n.storage,
                storage_factory: Some(n.storage_factory),
                pool: client.pool.clone(),
                status: TorrentStatus::FetchingMetadata,
                seed_mode: n.seed,
                have: Bitfield::new(0),
                availability: Vec::new(),
                downloading: HashMap::new(),
                verifying: HashSet::new(),
                peers: HashMap::new(),
                next_key: 1,
                known: HashMap::new(),
                meta: None,
                trackers,
                url_list,
                downloaded: 0,
                uploaded: 0,
                hash_fails: 0,
                strikes: HashMap::new(),
                strike_order: VecDeque::new(),
                last_choke: now,
                last_optimistic: now,
                optimistic: None,
                completed_in_session: false,
                last_dht: None,
                our_id: client.peer_id,
                listen_port: client.listen.port(),
                own_max_peers: None,
                own_upload_slots: None,
                gate: client.gate.clone(),
                use_utp: cfg.utp,
                mse: cfg.encryption,
                pex: cfg.pex,
                resume: None,
                checking: false,
                pieces_checked: 0,
                prior_uploaded: 0,
                prior_downloaded: 0,
                file_prio: Vec::new(),
                piece_rank: Vec::new(),
                sequential: n.sequential,
                urgent: HashMap::new(),
                windows: HashMap::new(),
                waiters: Vec::new(),
                next_reader: 1,
                resume_gen: 1,
                saved_gen: 0,
                saved_stats: (0, 0),
                last_save: now,
                save_now: None,
            }),
        });
        let mut cx = Cx::default();
        {
            let mut st = ts.lock();
            if n.paused {
                st.status = TorrentStatus::Paused;
            }
            match n.resume {
                Some(Ok(r)) => {
                    st.prior_uploaded = r.uploaded;
                    st.prior_downloaded = r.downloaded;
                    st.seeding_before = r.seeding_time;
                    st.resume = Some(r);
                }
                Some(Err(e)) => cx.events.push(TorrentEvent::ResumeRejected(e)),
                None => {}
            }
            if let Some(info) = n.info {
                st.set_info(info, &mut cx);
            }
            let now = Instant::now();
            for p in n.peers {
                st.add_known(p, now, PeerSource::Manual);
            }
        }
        ts.finish(cx);
        ts
    }

    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'_, TorrentState> {
        self.st.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Runs `f` under the lock, then carries out its effects.
    pub(crate) fn with<R>(self: &Arc<Self>, f: impl FnOnce(&mut TorrentState, &mut Cx) -> R) -> R {
        let mut cx = Cx::default();
        let r = {
            let mut st = self.lock();
            f(&mut st, &mut cx)
        };
        self.finish(cx);
        r
    }

    pub(crate) fn finish(self: &Arc<Self>, mut cx: Cx) {
        for l in cx.close.drain(..) {
            l.close();
        }
        let later = std::mem::take(&mut cx.later);
        let _later = RunLater(later);
        if !cx.events.is_empty() {
            self.cv.notify_all();
        }
        let Some(client) = self.client.upgrade() else {
            return;
        };
        for (d, slot) in cx.dials {
            super::peer::dial(&client, self, d, slot);
        }
        for a in cx.dht_ping {
            client.dht_ping(a);
        }
        for a in cx.aliases {
            client.add_alias(a, self.info_hash);
        }
        for f in cx.web {
            webseed::start(&client, self, f);
        }
        if let Some(e) = cx.announce {
            super::announce(&client, self, e, true);
        }
        if let Some(cb) = &client.cfg.on_event {
            for e in &cx.events {
                cb(self.info_hash, e);
            }
        }
    }
}

/// Runs what was left for after the lock when dropped (on every return of `finish`).
struct RunLater(Vec<Box<dyn FnOnce() + Send>>);

impl Drop for RunLater {
    fn drop(&mut self) {
        for f in self.0.drain(..) {
            f();
        }
    }
}

fn block_count(len: u32) -> usize {
    len.div_ceil(BLOCK_SIZE) as usize
}

/// Bytes of `info` not in `have`, in O(1): every piece has `piece_length` bytes except the
/// last, so no per-piece scan is needed (piece counts may be large).
fn bytes_left(info: &Info, have: &Bitfield) -> u64 {
    let n = info.num_pieces();
    if n == 0 {
        return 0;
    }
    let pl = u64::from(info.piece_length);
    let mut owned = have.count() as u64 * pl;
    let last = u64::from(info.piece_size(n - 1));
    if have.get(n - 1) {
        owned = owned.saturating_sub(pl - last);
    }
    info.total_length.saturating_sub(owned)
}

impl TorrentState {
    pub(crate) fn stats(&self) -> TorrentStats {
        let (have, total) = (self.have.count(), self.have.len());
        let left = self.info.as_ref().map_or(0, |i| bytes_left(i, &self.have));
        TorrentStats {
            status: self.status,
            pieces_have: have,
            pieces_total: total,
            bytes_left: left,
            total_size: self.info.as_ref().map_or(0, |i| i.total_length),
            downloaded: self.downloaded,
            uploaded: self.uploaded,
            peers: self.peers.len(),
            known_peers: self.known.len(),
            hash_fails: self.hash_fails,
            seeders: self
                .peers
                .values()
                .filter(|p| p.have.is_full() && !p.have.is_empty())
                .count(),
            seeding_time: self.seeding_time(Instant::now()),
            web_seeds_active: self.web_seeds.iter().filter(|w| w.piece.is_some()).count(),
            pieces_checked: self.pieces_checked,
            total_uploaded: self.prior_uploaded + self.uploaded,
            total_downloaded: self.prior_downloaded + self.downloaded,
        }
    }

    fn seeding_time(&self, now: Instant) -> Duration {
        self.seeding_before
            + self
                .seeding_since
                .map_or(Duration::ZERO, |s| now.duration_since(s))
    }

    pub(crate) fn set_rate_limits(&mut self, l: RateLimits) {
        self.resume_gen += 1;
        self.up.set_rate(l.upload);
        self.down.set_rate(l.download);
    }

    pub(crate) fn rate_limits(&self) -> RateLimits {
        RateLimits::new(self.up.rate(), self.down.rate())
    }

    /// Connections this torrent keeps.
    pub(crate) fn max_peers(&self) -> usize {
        self.own_max_peers
            .unwrap_or_else(|| self.gate.max_peers_per_torrent())
    }

    fn upload_slots(&self) -> usize {
        self.own_upload_slots
            .unwrap_or_else(|| self.gate.upload_slots())
    }

    pub(crate) fn limits(&self) -> TorrentLimits {
        TorrentLimits {
            max_peers: self.own_max_peers,
            upload_slots: self.own_upload_slots,
            rate_limits: self.rate_limits(),
        }
    }

    /// Takes new limits in place: past the connection bound the peers that gave and took
    /// least go; the upload slots are chosen again at once.
    pub(crate) fn set_limits(&mut self, l: TorrentLimits, cx: &mut Cx) {
        self.own_max_peers = l.max_peers;
        self.own_upload_slots = l.upload_slots;
        self.set_rate_limits(l.rate_limits);
        self.limits_changed(cx);
    }

    /// The client's or the torrent's limits changed.
    pub(crate) fn limits_changed(&mut self, cx: &mut Cx) {
        let excess = self.peers.len().saturating_sub(self.max_peers());
        self.drop_worst(excess, cx);
        if self.running() {
            self.rechoke(Instant::now());
            self.connect_more(Instant::now(), cx);
        }
    }

    /// Drops the `n` peers that moved the fewest bytes.
    pub(crate) fn drop_worst(&mut self, n: usize, cx: &mut Cx) -> usize {
        if n == 0 {
            return 0;
        }
        let mut keys: Vec<(u64, u64)> = self
            .peers
            .iter()
            .map(|(k, p)| (p.downloaded + p.uploaded, *k))
            .collect();
        keys.sort_unstable();
        let n = n.min(keys.len());
        for &(_, k) in &keys[..n] {
            self.remove_peer(k, cx);
        }
        n
    }

    /// Closes the connected peers the filter now refuses.
    pub(crate) fn refilter(&mut self, cx: &mut Cx) {
        let refused: Vec<u64> = self
            .peers
            .iter()
            .filter(|(_, p)| !self.gate.allows(&p.addr))
            .map(|(k, _)| *k)
            .collect();
        for k in refused {
            self.remove_peer(k, cx);
        }
        let gate = self.gate.clone();
        self.known.retain(|a, k| k.connected || gate.allows(a));
    }

    pub(crate) fn add_web_seed(&mut self, url: &str) {
        if self.web_seeds.len() < MAX_WEB_SEEDS && !self.web_seeds.iter().any(|w| w.url == url) {
            self.web_seeds
                .push(WebSeed::new(url.to_owned(), Instant::now()));
            self.url_list.push(url.to_owned());
            self.resume_gen += 1;
        }
    }

    /// Whether a request may go out now (no clock read without a download limit).
    fn may_download(&mut self) -> bool {
        if !self.down.limited() && !self.rates.down_limited() {
            return true;
        }
        let now = Instant::now();
        self.down.ready(now) && self.rates.down_ready(now)
    }

    fn took_download(&mut self, n: u64) {
        self.down.take(n);
        self.rates.down_take(n);
    }

    fn upload_limited(&self) -> bool {
        self.up.limited() || self.rates.up_limited()
    }

    fn may_upload(&mut self) -> bool {
        if !self.upload_limited() {
            return true;
        }
        let now = Instant::now();
        self.up.ready(now) && self.rates.up_ready(now)
    }

    pub(crate) fn peer_infos(&self) -> Vec<PeerInfo> {
        self.peers
            .values()
            .map(|p| PeerInfo {
                addr: p.addr,
                id: p.id,
                client: p.client_name.clone(),
                utp: p.link.is_utp(),
                encrypted: p.encrypted,
                outgoing: p.outgoing,
                pieces: p.have.count(),
                downloaded: p.downloaded,
                uploaded: p.uploaded,
                am_choking: p.am_choking,
                peer_choking: p.peer_choking,
                v2: p.v2,
                source: if p.outgoing {
                    self.known
                        .get(&p.addr)
                        .map_or(PeerSource::Manual, |k| k.source)
                } else {
                    PeerSource::Incoming
                },
            })
            .collect()
    }

    pub(crate) fn metainfo(&self) -> Option<MetaInfo> {
        let info = self.info.as_ref()?;
        let mut mi = MetaInfo::from_info((**info).clone());
        mi.piece_layers = self.layers.clone();
        let mut urls: Vec<Vec<String>> = Vec::new();
        for t in &self.trackers {
            if !urls.iter().any(|u| u[0] == t.url) {
                urls.push(vec![t.url.clone()]);
            }
        }
        if let Some(first) = urls.first() {
            mi.announce = first.first().cloned();
        }
        if urls.len() > 1 {
            mi.announce_list = urls;
        }
        mi.url_list = self.url_list.clone();
        Some(mi)
    }

    pub(crate) fn is_complete(&self) -> bool {
        self.info.is_some() && self.have.is_full()
    }

    pub(crate) fn bytes_left(&self) -> u64 {
        self.stats().bytes_left
    }

    pub(crate) fn running(&self) -> bool {
        !matches!(self.status, TorrentStatus::Paused | TorrentStatus::Error)
    }

    pub(crate) fn add_known(&mut self, addr: SocketAddr, now: Instant, source: PeerSource) {
        if addr.port() == 0 || addr.ip().is_unspecified() {
            return;
        }
        if addr.port() == self.listen_port && (addr.ip().is_loopback()) {
            return; // ourselves
        }
        if self.known.len() >= 2000 || !self.gate.allows_dial(&addr) {
            return;
        }
        self.known.entry(addr).or_insert(Known {
            failures: 0,
            next_try: now,
            connected: false,
            connecting: None,
            plaintext: false,
            no_utp: false,
            banned: false,
            source,
        });
    }

    /// Adds peers from any source and dials them right away.
    pub(crate) fn add_peers(&mut self, peers: &[SocketAddr], source: PeerSource, cx: &mut Cx) {
        let now = Instant::now();
        for &p in peers {
            self.add_known(p, now, source);
        }
        self.connect_more(now, cx);
    }

    // ---- info and checking -------------------------------------------------------------

    pub(crate) fn set_info(&mut self, info: Info, cx: &mut Cx) {
        if self.info.is_some() {
            return;
        }
        let n = info.num_pieces();
        self.private = info.private;
        if self.name.is_none() {
            self.name = Some(info.name.clone());
        }
        // A magnet link names one hash; the dictionary may carry the other one too.
        if let Some(v2) = info.info_hash_v2() {
            self.info_hash_v2 = Some(v2);
        }
        let more: Vec<InfoHash> = info
            .info_hash_v1()
            .into_iter()
            .chain(info.info_hash_v2().map(|v| v.truncated()))
            .filter(|h| !self.hashes.contains(h))
            .collect();
        for h in more {
            self.hashes.push(h);
            cx.aliases.push(h);
            let urls: Vec<String> = self
                .trackers
                .iter()
                .filter(|t| t.info_hash == self.info_hash)
                .map(|t| t.url.clone())
                .collect();
            let now = Instant::now();
            for url in urls {
                self.trackers.push(TrackerSlot::new(url, h, now));
            }
        }
        // Layers that came with a .torrent of a different dictionary do not count.
        let stale: Vec<Hash> = self
            .layers
            .iter()
            .filter(|(r, l)| !info.check_piece_layer(r, l))
            .map(|(r, _)| *r)
            .collect();
        if !stale.is_empty() {
            self.layers = PieceLayers::new();
        }
        if self.storage.is_none() {
            if let Some(f) = self.storage_factory.take() {
                self.storage = Some(f(&info));
            }
        }
        self.have = Bitfield::new(n);
        self.availability = vec![0; n];
        if let Some(r) = &self.resume {
            for (root, layer) in r.layers_for(&info).iter() {
                if self.layers.get(root).is_none() {
                    self.layers.insert(&info, *root, layer.to_vec());
                }
            }
        }
        self.resume_gen += 1;
        let info = Arc::new(info);
        self.info = Some(info);
        self.meta = None;
        self.update_blocked();
        self.update_ranks();
        // Peers that told us their pieces before we knew how many there are.
        let keys: Vec<u64> = self.peers.keys().copied().collect();
        for k in keys {
            let Some(p) = self.peers.get_mut(&k) else {
                continue;
            };
            let mut bf = Bitfield::new(n);
            if p.early_all {
                bf = Bitfield::full(n);
            } else if let Some(b) = p.early_bits.take() {
                bf = Bitfield::from_bytes(&b, n).unwrap_or_else(|| Bitfield::new(n));
            }
            for &i in &p.early_haves {
                bf.set(i as usize, true);
            }
            p.early_haves.clear();
            for i in bf.ones() {
                self.availability[i] += 1;
            }
            p.have = bf;
            // We said have-none (or an empty bitfield) at the handshake; nothing to correct.
            if p.fast && p.addr.is_ipv4() {
                if let IpAddr::V4(ip) = p.addr.ip() {
                    for i in allowed_fast_set(&self.info_hash, ip, n as u32, ALLOWED_FAST) {
                        p.send(&Message::AllowedFast(i));
                    }
                }
            }
        }
        cx.events.push(TorrentEvent::MetadataReceived);
        self.start_check(cx);
    }

    fn start_check(&mut self, cx: &mut Cx) {
        self.start_check_with(false, cx);
    }

    /// Checks the storage: `full` reads every piece back whatever the storage says it holds
    /// (a recheck).
    fn start_check_with(&mut self, full: bool, cx: &mut Cx) {
        let (Some(info), Some(storage)) = (self.info.clone(), self.storage.clone()) else {
            return;
        };
        let resume = self.resume.take();
        if self.seed_mode && !full {
            self.have = Bitfield::full(info.num_pieces());
            self.checked(cx);
            return;
        }
        if !full && !storage.may_have_data() {
            if resume.as_ref().is_some_and(|r| r.pieces.is_some()) {
                cx.events.push(TorrentEvent::ResumeAccepted {
                    pieces: 0,
                    rechecking: 0,
                });
            }
            self.checked(cx);
            return;
        }
        // Claimed pieces, with what the files looked like when they were claimed.
        let claimed = resume.and_then(|r| {
            let bf = Bitfield::from_bytes(r.pieces.as_deref()?, info.num_pieces())?;
            Some((bf, r.files, r.clean))
        });
        if self.status != TorrentStatus::Paused {
            self.status = TorrentStatus::Checking;
        }
        self.checking = true;
        let me = self.me.clone();
        let layers = self.layers.clone();
        let job = Box::new(move || {
            let (mut bf, todo, accepted) = match claimed {
                Some((bf, saved, clean)) => {
                    let now = storage.file_stamps();
                    let p = resume::plan(
                        &info,
                        &bf,
                        saved.as_deref(),
                        now.as_deref(),
                        clean,
                        storage.may_have_data(),
                    );
                    let ev = TorrentEvent::ResumeAccepted {
                        pieces: p.trusted.count(),
                        rechecking: p.recheck.len(),
                    };
                    (p.trusted, p.recheck, Some(ev))
                }
                None => (
                    Bitfield::new(info.num_pieces()),
                    (0..info.num_pieces()).collect(),
                    None,
                ),
            };
            for &i in &todo {
                let len = info.piece_size(i) as usize;
                if let Ok(d) = storage.read(info.piece_offset(i), len) {
                    if info.verify_piece_with(&layers, i, &d) {
                        bf.set(i, true);
                    }
                }
            }
            if let Some(t) = me.upgrade() {
                t.with(|st, cx| {
                    st.checking = false;
                    st.pieces_checked += todo.len() as u64;
                    st.have = bf;
                    cx.events.extend(accepted);
                    st.checked(cx);
                });
            }
        });
        if self.pool.try_execute(job).is_err() {
            self.checking = false;
            self.status = TorrentStatus::Error;
            cx.events
                .push(TorrentEvent::Error("disk pool refused the check".into()));
        }
    }

    fn checked(&mut self, cx: &mut Cx) {
        self.resume_gen += 1;
        self.save_now = Some(Instant::now());
        let complete = self.have.is_full();
        if self.status != TorrentStatus::Paused {
            self.status = if complete {
                TorrentStatus::Seeding
            } else {
                TorrentStatus::Downloading
            };
        }
        cx.events.push(TorrentEvent::Checked {
            pieces: self.have.count(),
        });
        self.wake_readers(cx);
        // Tell the peers that connected meanwhile.
        let have: Vec<usize> = self.have.ones().collect();
        let keys: Vec<u64> = self.peers.keys().copied().collect();
        for k in keys {
            if let Some(p) = self.peers.get_mut(&k) {
                for &i in &have {
                    p.send(&Message::Have(i as u32));
                }
            }
            self.update_interest(k);
            self.fill_requests(k);
        }
        if complete {
            self.cv_notify();
        }
        self.connect_more(Instant::now(), cx);
    }

    fn cv_notify(&self) {
        if let Some(t) = self.me.upgrade() {
            t.cv.notify_all();
        }
    }

    // ---- peers --------------------------------------------------------------------------

    /// Registers a handshaken connection; `None` refuses it (a duplicate, ourselves, full).
    #[allow(clippy::too_many_arguments)]
    /// Whether a connection asserting `peer_id` may replace the existing peer recorded
    /// under that id. The peer coming back (same direction, same host) and the
    /// simultaneous dial (opposite directions, same host, the lower peer ID's side
    /// keeps the connection it started) replace it; a match from a *different*
    /// address never does: the asserted id may belong to a peer the attacker
    /// impersonates, and replacing would drop the real peer and register the
    /// attacker as it (audit finding X-2302b4f4a1).
    fn replaces_matched_peer(
        existing_outgoing: bool,
        existing_ip: IpAddr,
        our_id: &PeerId,
        peer_id: &PeerId,
        outgoing: bool,
        addr_ip: IpAddr,
    ) -> bool {
        let came_back = existing_outgoing == outgoing && existing_ip == addr_ip;
        if came_back {
            return true;
        }
        let keep_ours = our_id < peer_id;
        existing_outgoing != outgoing && keep_ours == outgoing && existing_ip == addr_ip
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn add_peer(
        &mut self,
        link: Link,
        enc: Option<Rc4>,
        hs: &Handshake,
        addr: SocketAddr,
        outgoing: bool,
        encrypted: bool,
        conn_slot: Option<ConnSlot>,
        cx: &mut Cx,
    ) -> Option<u64> {
        let now = Instant::now();
        if hs.peer_id == self.our_id {
            if let Some(k) = self.known.get_mut(&addr) {
                k.banned = true;
                k.connecting = None;
            }
            return None;
        }
        // Two connections to one peer (both sides dialed at once): both sides keep the one the
        // lower peer ID started, so they agree on which to drop. A second connection the same way
        // from the same host is the peer come back (it removed the torrent and added it again, or
        // lost the connection) before this side saw the first close, whose close may come later
        // on another I/O thread: the new one replaces it, rather than being refused and leaving
        // the peer to wait out its dial backoff. A match from a different address is none of
        // these (X-2302b4f4a1).
        if let Some((&old, p)) = self.peers.iter().find(|(_, p)| p.id == hs.peer_id) {
            if !Self::replaces_matched_peer(
                p.outgoing,
                p.addr.ip(),
                &self.our_id,
                &hs.peer_id,
                outgoing,
                addr.ip(),
            ) {
                if let Some(k) = self.known.get_mut(&addr) {
                    k.connecting = None;
                }
                return None;
            }
            self.remove_peer(old, cx);
        }
        if !self.running()
            || self.is_banned(addr.ip())
            || self.peers.len() >= self.max_peers() + 5
            || !self.gate.allows(&addr)
        {
            if let Some(k) = self.known.get_mut(&addr) {
                k.connecting = None;
            }
            return None;
        }
        // An incoming connection reserved its slot at accept; a dialed one takes it now.
        let _slot = match conn_slot {
            Some(slot) => slot,
            None => match self.gate.try_take_conn() {
                Some(slot) => slot,
                None => {
                    if let Some(k) = self.known.get_mut(&addr) {
                        k.connecting = None;
                    }
                    return None;
                }
            },
        };
        let key = self.next_key;
        self.next_key += 1;
        let n = self.have.len();
        let mut p = Peer {
            addr,
            link,
            enc,
            id: hs.peer_id,
            outgoing,
            encrypted,
            ext: hs.extended(),
            fast: hs.fast(),
            dht: hs.dht(),
            v2: hs.v2(),
            hash_asked: 0,
            hash_serving: 0,
            hash_rejects: 0,
            am_choking: true,
            am_interested: false,
            peer_choking: true,
            peer_interested: false,
            have: Bitfield::new(n),
            early_bits: None,
            early_all: false,
            early_haves: Vec::new(),
            ut_metadata: 0,
            ut_pex: 0,
            metadata_size: None,
            listen_port: None,
            client_name: None,
            reqq: 250,
            requests: Vec::new(),
            serving: HashSet::new(),
            meta_serving: HashSet::new(),
            allowed_fast: HashSet::new(),
            dl_round: 0,
            ul_round: 0,
            downloaded: 0,
            uploaded: 0,
            last_recv: now,
            last_sent: now,
            last_piece: now,
            pex_sent: HashSet::new(),
            // The first PEX message goes out at the next tick, then one a minute.
            last_pex: now.checked_sub(PEX_INTERVAL).unwrap_or(now),
            unchoked_at: now,
            _slot,
        };
        if p.ext {
            let mut h = ExtendedHandshake::default();
            h.m.insert("ut_metadata".into(), UT_METADATA);
            if self.pex && !self.private {
                h.m.insert("ut_pex".into(), UT_PEX);
            }
            h.v = Some(concat!("akio-bittorrent ", env!("CARGO_PKG_VERSION")).into());
            h.p = Some(self.listen_port);
            h.reqq = Some(MAX_SERVING as u32);
            h.metadata_size = self.info.as_ref().map(|i| i.raw().len() as u32);
            h.yourip = Some(addr.ip());
            p.send(&Message::Extended {
                id: 0,
                payload: h.encode(),
            });
        }
        if self.info.is_some() && self.status != TorrentStatus::Checking {
            if p.fast && self.have.is_full() {
                p.send(&Message::HaveAll);
            } else if p.fast && self.have.count() == 0 {
                p.send(&Message::HaveNone);
            } else {
                p.send(&Message::Bitfield(self.have.as_bytes().to_vec()));
            }
        } else if p.fast {
            p.send(&Message::HaveNone);
        }
        if p.dht {
            if let Some(port) = self.dht_port() {
                p.send(&Message::Port(port));
            }
        }
        if p.fast {
            if let (Some(info), IpAddr::V4(ip)) = (&self.info, addr.ip()) {
                for i in
                    allowed_fast_set(&self.info_hash, ip, info.num_pieces() as u32, ALLOWED_FAST)
                {
                    p.send(&Message::AllowedFast(i));
                }
            }
        }
        self.peers.insert(key, p);
        if outgoing {
            if let Some(k) = self.known.get_mut(&addr) {
                k.connected = true;
                k.connecting = None;
                k.failures = 0;
            }
        }
        cx.events.push(TorrentEvent::PeerConnected(addr));
        Some(key)
    }

    fn dht_port(&self) -> Option<u16> {
        let client = self.me.upgrade()?.client.upgrade()?;
        client.dht.is_some().then_some(client.listen.port())
    }

    pub(crate) fn remove_peer(&mut self, key: u64, cx: &mut Cx) {
        let Some(p) = self.peers.remove(&key) else {
            return;
        };
        for i in p.have.ones() {
            if let Some(a) = self.availability.get_mut(i) {
                *a = a.saturating_sub(1);
            }
        }
        for (r, _) in &p.requests {
            self.release(r);
        }
        if let Some(m) = &mut self.meta {
            m.asked.retain(|_, (k, _)| *k != key);
        }
        for l in self.layer_dl.values_mut() {
            l.asked.retain(|_, (k, ..)| *k != key);
        }
        self.upload_wait.retain(|(k, _)| *k != key);
        if self.optimistic == Some(key) {
            self.optimistic = None;
        }
        if let Some(k) = self.known.get_mut(&p.listen_addr()) {
            k.connected = false;
            k.connecting = None;
            k.next_try = Instant::now() + Duration::from_secs(30);
        }
        cx.close.push(p.link.clone());
        cx.events.push(TorrentEvent::PeerDisconnected(p.addr));
        // Others may take its pieces.
        let keys: Vec<u64> = self.peers.keys().copied().collect();
        for k in keys {
            self.fill_requests(k);
        }
    }

    /// A dial that failed before the handshake: back off, or retry another way.
    pub(crate) fn dial_failed(&mut self, d: Dial, cx: &mut Cx) {
        let now = Instant::now();
        let Some(k) = self.known.get_mut(&d.addr) else {
            return;
        };
        k.connecting = None;
        if d.utp {
            // uTP did not work: TCP next, at once.
            k.no_utp = true;
            k.next_try = now;
        } else if d.mse && self.mse == crate::mse::Policy::Prefer && !k.plaintext {
            k.plaintext = true;
            k.next_try = now;
        } else {
            k.failures += 1;
            k.no_utp = false;
            k.plaintext = false;
            k.next_try = now + Duration::from_secs(15 * u64::from(1 + k.failures.min(20)));
        }
        self.connect_more(now, cx);
    }

    pub(crate) fn connect_more(&mut self, now: Instant, cx: &mut Cx) {
        if !self.running() || self.status == TorrentStatus::Checking {
            return;
        }
        if self.is_complete() && self.status == TorrentStatus::Seeding {
            // Seeders wait to be found, and still dial leechers they learned of.
        }
        let connecting = self
            .known
            .values()
            .filter(|k| k.connecting.is_some())
            .count();
        let mut room = self
            .max_peers()
            .saturating_sub(self.peers.len() + connecting)
            .min(8);
        if room == 0 {
            return;
        }
        let connected: HashSet<SocketAddr> = self.peers.values().map(Peer::listen_addr).collect();
        for (addr, k) in &mut self.known {
            if room == 0 {
                break;
            }
            if let Some(at) = k.connecting {
                if now.duration_since(at) > Duration::from_secs(60) {
                    k.connecting = None;
                }
                continue;
            }
            if k.banned || k.connected || connected.contains(addr) || k.next_try > now {
                continue;
            }
            if self
                .strikes
                .get(&addr.ip())
                .is_some_and(|&n| n >= HASH_STRIKES)
            {
                continue;
            }
            if !self.gate.allows_dial(addr) {
                continue;
            }
            // The client's bounds of dials and connections.
            let Some(slot) = self.gate.reserve_dial() else {
                break;
            };
            k.connecting = Some(now);
            room -= 1;
            let d = Dial {
                addr: *addr,
                utp: self.use_utp && !k.no_utp,
                mse: match self.mse {
                    crate::mse::Policy::Disabled => false,
                    crate::mse::Policy::Require => true,
                    crate::mse::Policy::Prefer => !k.plaintext,
                },
            };
            cx.dials.push((d, slot));
        }
    }

    // ---- priorities and readers --------------------------------------------------------

    /// Piece `i`'s rank (0: not wanted).
    fn rank(&self, i: u32) -> u8 {
        if self.urgent.contains_key(&i) {
            return RANK_URGENT;
        }
        if self.windows.values().any(|&(s, e)| i >= s && i < e) {
            return RANK_WINDOW;
        }
        self.piece_rank.get(i as usize).copied().unwrap_or(1)
    }

    /// A reader waits or reads ahead: pieces are taken in order of rank.
    fn reading(&self) -> bool {
        !self.urgent.is_empty() || !self.windows.is_empty()
    }

    /// Recomputes the pieces' ranks from the file priorities.
    fn update_ranks(&mut self) {
        let Some(info) = self.info.clone() else {
            return;
        };
        if self.file_prio.iter().all(|p| *p == FilePriority::Normal) {
            self.piece_rank = Vec::new();
            return;
        }
        let mut r = vec![0u8; info.num_pieces()];
        for (f, file) in info.files.iter().enumerate() {
            if file.padding || file.length == 0 {
                continue;
            }
            let v = match self.file_prio.get(f).copied().unwrap_or_default() {
                FilePriority::Skip => 0,
                FilePriority::Normal => 1,
                FilePriority::High => 2,
            };
            for i in info.file_pieces(f) {
                r[i] = r[i].max(v);
            }
        }
        self.piece_rank = r;
    }

    pub(crate) fn file_priorities(&self) -> Vec<FilePriority> {
        let n = self
            .info
            .as_ref()
            .map_or(self.file_prio.len(), |i| i.files.len());
        (0..n)
            .map(|f| self.file_prio.get(f).copied().unwrap_or_default())
            .collect()
    }

    pub(crate) fn set_file_priorities(&mut self, p: &[FilePriority], cx: &mut Cx) {
        self.file_prio = p.to_vec();
        self.update_ranks();
        self.wanted_changed(cx);
    }

    /// What is wanted changed: interest and requests again, dials for a torrent that wants
    /// again.
    fn wanted_changed(&mut self, cx: &mut Cx) {
        let keys: Vec<u64> = self.peers.keys().copied().collect();
        for k in keys {
            self.update_interest(k);
            self.fill_requests(k);
        }
        self.web_seed_work(Instant::now(), cx);
    }

    pub(crate) fn sequential(&self) -> bool {
        self.sequential
    }

    pub(crate) fn set_sequential(&mut self, on: bool, cx: &mut Cx) {
        if self.sequential != on {
            self.sequential = on;
            self.wanted_changed(cx);
        }
    }

    /// The pieces had, one `bool` each (empty before the info dictionary).
    pub(crate) fn pieces_had(&self) -> Vec<bool> {
        (0..self.have.len()).map(|i| self.have.get(i)).collect()
    }

    /// Each file's bytes had, in [`Info::files`] order: the bytes of its pieces had (empty
    /// before the info dictionary).
    pub(crate) fn file_progress(&self) -> Vec<u64> {
        let Some(info) = self.info.as_ref() else {
            return Vec::new();
        };
        let pl = u64::from(info.piece_length);
        info.files
            .iter()
            .enumerate()
            .map(|(f, file)| {
                let (start, end) = (file.offset, file.offset + file.length);
                info.file_pieces(f)
                    .filter(|&i| self.have.get(i))
                    .map(|i| {
                        let ps = i as u64 * pl;
                        let pe = ps + u64::from(info.piece_size(i));
                        pe.min(end).saturating_sub(ps.max(start))
                    })
                    .sum()
            })
            .collect()
    }

    /// Whether every wanted piece is had (every piece, without skipped files).
    pub(crate) fn wanted_complete(&self) -> bool {
        self.info.is_some()
            && (0..self.have.len()).all(|i| self.have.get(i) || self.rank(i as u32) == 0)
    }

    pub(crate) fn new_reader(&mut self) -> u64 {
        let id = self.next_reader;
        self.next_reader += 1;
        id
    }

    pub(crate) fn drop_reader(&mut self, id: u64) {
        self.windows.remove(&id);
    }

    /// Reads `len` bytes at `off` of the torrent's data once their pieces are had, asking for
    /// them first; `ahead` bytes after them are read ahead by reader `id`.
    pub(crate) fn read(
        &mut self,
        id: u64,
        off: u64,
        len: usize,
        ahead: u64,
        done: ReadDone,
        cx: &mut Cx,
    ) {
        let Some(info) = self.info.clone() else {
            return cx.later.push(Box::new(move || {
                done(Err(std::io::ErrorKind::NotFound.into()));
            }));
        };
        let pl = u64::from(info.piece_length);
        let n = info.num_pieces() as u32;
        let first = (off / pl) as u32;
        let end = ((off + len as u64).div_ceil(pl) as u32).min(n);
        let ahead_end = ((off + len as u64 + ahead).div_ceil(pl) as u32).min(n);
        if ahead_end > end {
            self.windows.insert(id, (end, ahead_end));
        } else {
            self.windows.remove(&id);
        }
        if (first..end).all(|i| self.have.get(i as usize)) || len == 0 {
            self.start_read_for(off, len, done, cx);
        } else if self.waiters.len() >= MAX_WAITERS {
            cx.later.push(Box::new(move || {
                done(Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "too many reads waiting for their pieces",
                )));
            }));
        } else {
            for i in first..end {
                if !self.have.get(i as usize) {
                    *self.urgent.entry(i).or_default() += 1;
                }
            }
            self.waiters.push(Waiter {
                first,
                end,
                off,
                len,
                done,
            });
        }
        self.wanted_changed(cx);
    }

    /// Reads on the pool; `done` runs there.
    fn start_read_for(&self, off: u64, len: usize, done: ReadDone, cx: &mut Cx) {
        let Some(storage) = self.storage.clone() else {
            return cx.later.push(Box::new(move || {
                done(Err(std::io::ErrorKind::NotFound.into()));
            }));
        };
        if len == 0 {
            return cx.later.push(Box::new(move || done(Ok(Vec::new()))));
        }
        // Like a downloaded piece, a read admitted is not refused for a full queue; only a pool
        // shut down refuses it.
        let slot = Arc::new(Mutex::new(Some(done)));
        let mine = slot.clone();
        let job = Box::new(move || {
            let done = mine.lock().unwrap_or_else(|p| p.into_inner()).take();
            if let Some(done) = done {
                done(storage.read(off, len));
            }
        });
        if self.pool.resume(job).is_err() {
            cx.later.push(Box::new(move || {
                let done = slot.lock().unwrap_or_else(|p| p.into_inner()).take();
                if let Some(done) = done {
                    done(Err(std::io::Error::other("client closed")));
                }
            }));
        }
    }

    /// Starts the reads whose pieces are all had now.
    fn wake_readers(&mut self, cx: &mut Cx) {
        if self.waiters.is_empty() {
            return;
        }
        let mut i = 0;
        while i < self.waiters.len() {
            let w = &self.waiters[i];
            if (w.first..w.end).all(|p| self.have.get(p as usize)) {
                let w = self.waiters.swap_remove(i);
                for p in w.first..w.end {
                    self.unurge(p);
                }
                self.start_read_for(w.off, w.len, w.done, cx);
            } else {
                i += 1;
            }
        }
    }

    fn unurge(&mut self, p: u32) {
        if let Some(c) = self.urgent.get_mut(&p) {
            *c -= 1;
            if *c == 0 {
                self.urgent.remove(&p);
            }
        }
    }

    /// Fails every waiting read (the torrent was removed, the client closed).
    pub(crate) fn fail_readers(&mut self, why: &'static str, cx: &mut Cx) {
        self.urgent.clear();
        self.windows.clear();
        for w in self.waiters.drain(..) {
            let done = w.done;
            cx.later.push(Box::new(move || {
                done(Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    why,
                )));
            }));
        }
    }

    // ---- interest, choking, requests ----------------------------------------------------

    fn wants_from(&self, p: &Peer) -> bool {
        self.info.is_some()
            && self.status != TorrentStatus::Checking
            && p.have.ones().any(|i| {
                !self.have.get(i)
                    && !self.verifying.contains(&(i as u32))
                    && !self.blocked.get(i)
                    && self.rank(i as u32) > 0
            })
    }

    /// Recomputes the pieces a missing piece layer keeps from being checked.
    fn update_blocked(&mut self) {
        let Some(info) = self.info.clone() else {
            return;
        };
        if info.has_v1() || self.layers.is_complete(&info) {
            self.blocked = Bitfield::new(0);
            return;
        }
        let mut b = Bitfield::new(info.num_pieces());
        for f in self.layers.missing(&info) {
            for i in info.file_pieces(f) {
                b.set(i, true);
            }
        }
        self.blocked = b;
    }

    fn web_busy(&self, i: u32) -> bool {
        self.web_seeds.iter().any(|w| w.piece == Some(i))
    }

    fn update_interest(&mut self, key: u64) {
        let Some(p) = self.peers.get(&key) else {
            return;
        };
        let want = self.wants_from(p);
        let Some(p) = self.peers.get_mut(&key) else {
            return;
        };
        if want != p.am_interested {
            p.am_interested = want;
            p.send(if want {
                &Message::Interested
            } else {
                &Message::NotInterested
            });
        }
    }

    fn release(&mut self, r: &Req) {
        if let Some(pd) = self.downloading.get_mut(&r.index) {
            let b = (r.begin / BLOCK_SIZE) as usize;
            if let (Some(st), Some(c)) = (pd.blocks.get_mut(b), pd.req_count.get_mut(b)) {
                *c = c.saturating_sub(1);
                if *st == 1 && *c == 0 {
                    *st = 0;
                }
            }
        }
    }

    /// The next block to ask peer `key` for; `pending` holds those picked for it already in
    /// this batch, not yet in its `requests`.
    fn pick_block(&mut self, key: u64, pending: &[Req]) -> Option<Req> {
        let info = self.info.clone()?;
        let p = self.peers.get(&key)?;
        let choked = p.peer_choking;
        let ok_piece = |i: u32| !choked || p.allowed_fast.contains(&i);
        // In the endgame a block is asked of a second peer, never of this one again.
        let mine: HashSet<Req> = p
            .requests
            .iter()
            .map(|(r, _)| *r)
            .chain(pending.iter().copied())
            .collect();
        // 1. A piece in progress.
        let mut partial: Vec<u32> = self
            .downloading
            .iter()
            .filter(|(i, pd)| p.have.get(**i as usize) && ok_piece(**i) && pd.blocks.contains(&0))
            .map(|(i, _)| *i)
            .collect();
        let seq = self.sequential;
        partial.sort_unstable_by_key(|i| {
            (
                std::cmp::Reverse(self.rank(*i)),
                if seq {
                    0
                } else {
                    self.availability.get(*i as usize).copied().unwrap_or(0)
                },
                *i,
            )
        });
        // A piece a reader wants that is not started goes before a partial piece it does not.
        let reader_first = self.reading()
            && partial.first().is_some_and(|&i| self.rank(i) < RANK_WINDOW)
            && self
                .urgent
                .keys()
                .copied()
                .chain(self.windows.values().flat_map(|&(s, e)| s..e))
                .any(|i| {
                    !self.have.get(i as usize)
                        && p.have.get(i as usize)
                        && ok_piece(i)
                        && !self.downloading.contains_key(&i)
                        && !self.verifying.contains(&i)
                        && !self.blocked.get(i as usize)
                        && !self.web_busy(i)
                });
        if let Some(&i) = partial.first().filter(|_| !reader_first) {
            let pd = self.downloading.get_mut(&i)?;
            let b = pd.blocks.iter().position(|&s| s == 0)?;
            pd.blocks[b] = 1;
            pd.req_count[b] += 1;
            let size = info.piece_size(i as usize);
            let begin = b as u32 * BLOCK_SIZE;
            return Some(Req {
                index: i,
                begin,
                length: BLOCK_SIZE.min(size - begin),
            });
        }
        // 2. A new piece: random among the first few, then rarest first. Scan the piece space
        // twice without materialising it: a remote v2 info dictionary may declare up to
        // MAX_PIECES pieces, and a per-request Vec of them is itself a large allocation.
        let n = info.num_pieces() as u32;
        let eligible = |i: u32| {
            !self.have.get(i as usize)
                && p.have.get(i as usize)
                && !self.downloading.contains_key(&i)
                && !self.verifying.contains(&i)
                && !self.blocked.get(i as usize)
                && ok_piece(i)
                && !self.web_busy(i)
                && self.rank(i) > 0
        };
        // The highest rank first: pieces reads wait for and readers' readahead in order, then
        // high-priority files, then the rest.
        let top = (0..n)
            .filter(|&i| eligible(i))
            .map(|i| self.rank(i))
            .max()
            .unwrap_or(0);
        let only_top = self.reading() || top > 1;
        let ordered = top >= RANK_WINDOW || self.sequential;
        let random_first = self.have.count() < RANDOM_FIRST;
        let mut ordered_first = None;
        let mut chosen = None;
        let mut seen = 0u64;
        let mut min_available = u16::MAX;
        for i in 0..n {
            if !eligible(i) || (only_top && self.rank(i) != top) {
                continue;
            }
            ordered_first.get_or_insert(i);
            if ordered {
                break;
            }
            if random_first {
                seen += 1;
                if u64::from(crate::rand_u32()) % seen == 0 {
                    chosen = Some(i);
                }
            } else {
                let available = self.availability[i as usize];
                if available < min_available {
                    min_available = available;
                    seen = 1;
                    chosen = Some(i);
                } else if available == min_available {
                    seen += 1;
                    if u64::from(crate::rand_u32()) % seen == 0 {
                        chosen = Some(i);
                    }
                }
            }
        }
        if let Some(i) = if ordered { ordered_first } else { chosen } {
            let size = info.piece_size(i as usize);
            let nb = block_count(size);
            let mut pd = PieceDl {
                blocks: vec![0; nb],
                req_count: vec![0; nb],
                buf: vec![0; size as usize],
                ..PieceDl::default()
            };
            pd.blocks[0] = 1;
            pd.req_count[0] = 1;
            self.downloading.insert(i, pd);
            return Some(Req {
                index: i,
                begin: 0,
                length: BLOCK_SIZE.min(size),
            });
        }
        // 3. Endgame: every missing block is requested; ask for one again from this peer.
        let mut best: Option<(u8, Req)> = None;
        for (&i, pd) in &self.downloading {
            if !p.have.get(i as usize) || !ok_piece(i) {
                continue;
            }
            let size = info.piece_size(i as usize);
            for (b, &s) in pd.blocks.iter().enumerate() {
                if s != 1 || pd.req_count[b] >= 2 {
                    continue;
                }
                let begin = b as u32 * BLOCK_SIZE;
                let r = Req {
                    index: i,
                    begin,
                    length: BLOCK_SIZE.min(size - begin),
                };
                if mine.contains(&r) {
                    continue;
                }
                if best.is_none_or(|(c, _)| pd.req_count[b] < c) {
                    best = Some((pd.req_count[b], r));
                }
            }
        }
        let (_, r) = best?;
        let pd = self.downloading.get_mut(&r.index)?;
        pd.req_count[(r.begin / BLOCK_SIZE) as usize] += 1;
        Some(r)
    }

    pub(crate) fn fill_requests(&mut self, key: u64) {
        if self.status == TorrentStatus::Checking
            || !self.running()
            || self.info.is_none()
            || self.gate.disk_full()
        {
            return;
        }
        let Some(p) = self.peers.get(&key) else {
            return;
        };
        if !p.am_interested || (p.peer_choking && p.allowed_fast.is_empty()) {
            return;
        }
        let target = p.reqq.clamp(2, PIPELINE);
        if p.requests.len() > target / 2 {
            return; // refill once half the pipeline is answered
        }
        let mut batch = Vec::new();
        while self
            .peers
            .get(&key)
            .is_some_and(|p| p.requests.len() + batch.len() < target)
        {
            if !self.may_download() {
                break; // the next tick refills
            }
            match self.pick_block(key, &batch) {
                Some(r) => {
                    self.took_download(u64::from(r.length));
                    batch.push(r);
                }
                None => break,
            }
        }
        if batch.is_empty() {
            return;
        }
        let Some(p) = self.peers.get_mut(&key) else {
            return;
        };
        let now = Instant::now();
        for r in batch {
            p.send(&Message::Request {
                index: r.index,
                begin: r.begin,
                length: r.length,
            });
            p.requests.push((r, now));
        }
    }

    fn rechoke(&mut self, now: Instant) {
        self.last_choke = now;
        let seeding = self.is_complete();
        let mut cands: Vec<(u64, u64)> = self
            .peers
            .iter()
            .filter(|(_, p)| p.peer_interested)
            .map(|(k, p)| (*k, if seeding { p.ul_round } else { p.dl_round }))
            .collect();
        cands.sort_by_key(|a| std::cmp::Reverse(a.1));
        let mut unchoke: HashSet<u64> = cands
            .iter()
            .take(self.upload_slots())
            .map(|(k, _)| *k)
            .collect();
        if now.duration_since(self.last_optimistic) >= OPTIMISTIC_INTERVAL
            || self.optimistic.is_none()
        {
            self.last_optimistic = now;
            let rest: Vec<u64> = cands
                .iter()
                .map(|(k, _)| *k)
                .filter(|k| !unchoke.contains(k))
                .collect();
            self.optimistic =
                (!rest.is_empty()).then(|| rest[crate::rand_u32() as usize % rest.len()]);
        }
        if let Some(o) = self.optimistic {
            unchoke.insert(o);
        }
        let mut choked = Vec::new();
        for (k, p) in &mut self.peers {
            let choke = !unchoke.contains(k);
            if choke != p.am_choking {
                p.am_choking = choke;
                if choke {
                    choked.push(*k);
                    p.send(&Message::Choke);
                    if p.fast {
                        for r in p.serving.drain().collect::<Vec<_>>() {
                            p.send(&Message::Reject {
                                index: r.index,
                                begin: r.begin,
                                length: r.length,
                            });
                        }
                    } else {
                        p.serving.clear();
                    }
                    p.meta_serving.clear();
                } else {
                    p.unchoked_at = now;
                    p.send(&Message::Unchoke);
                }
            }
            p.dl_round = 0;
            p.ul_round = 0;
        }
        if !choked.is_empty() && !self.upload_wait.is_empty() {
            self.upload_wait.retain(|(k, _)| !choked.contains(k));
        }
    }

    /// Unchokes an interested peer at once when an upload slot is free.
    fn quick_unchoke(&mut self, key: u64) {
        let unchoked = self.peers.values().filter(|p| !p.am_choking).count();
        if unchoked > self.upload_slots() {
            return;
        }
        if let Some(p) = self.peers.get_mut(&key) {
            if p.am_choking && p.peer_interested {
                p.am_choking = false;
                p.unchoked_at = Instant::now();
                p.send(&Message::Unchoke);
            }
        }
    }

    // ---- messages -----------------------------------------------------------------------

    pub(crate) fn on_message(&mut self, key: u64, m: Message, cx: &mut Cx) {
        let n = self.have.len();
        let has_info = self.info.is_some();
        {
            let Some(p) = self.peers.get_mut(&key) else {
                return;
            };
            p.last_recv = Instant::now();
        }
        match m {
            Message::KeepAlive => {}
            Message::Choke => {
                let Some(p) = self.peers.get_mut(&key) else {
                    return;
                };
                p.peer_choking = true;
                if !p.fast {
                    // Without the Fast extension a choke drops every request but allowed-fast ones.
                    let all = std::mem::take(&mut p.requests);
                    let (keep, dropped): (Vec<_>, Vec<_>) = all
                        .into_iter()
                        .partition(|(r, _)| p.allowed_fast.contains(&r.index));
                    p.requests = keep;
                    for (r, _) in dropped {
                        self.release(&r);
                    }
                }
            }
            Message::Unchoke => {
                if let Some(p) = self.peers.get_mut(&key) {
                    p.peer_choking = false;
                }
                self.fill_requests(key);
            }
            Message::Interested => {
                if let Some(p) = self.peers.get_mut(&key) {
                    p.peer_interested = true;
                }
                self.quick_unchoke(key);
            }
            Message::NotInterested => {
                if let Some(p) = self.peers.get_mut(&key) {
                    p.peer_interested = false;
                }
            }
            Message::Have(i) => {
                let Some(p) = self.peers.get_mut(&key) else {
                    return;
                };
                if !has_info {
                    if p.early_haves.len() < 100_000 {
                        p.early_haves.push(i);
                    }
                    return;
                }
                if (i as usize) >= n {
                    cx.close.push(p.link.clone());
                    return;
                }
                if !p.have.get(i as usize) {
                    p.have.set(i as usize, true);
                    self.availability[i as usize] += 1;
                }
                self.update_interest(key);
                self.fill_requests(key);
            }
            Message::Bitfield(b) => {
                let Some(p) = self.peers.get_mut(&key) else {
                    return;
                };
                if !has_info {
                    p.early_bits = Some(b);
                    return;
                }
                let Some(bf) = Bitfield::from_bytes(&b, n) else {
                    cx.close.push(p.link.clone());
                    return;
                };
                let old = std::mem::replace(&mut p.have, bf.clone());
                for i in old.ones() {
                    self.availability[i] = self.availability[i].saturating_sub(1);
                }
                for i in bf.ones() {
                    self.availability[i] += 1;
                }
                self.update_interest(key);
                self.fill_requests(key);
            }
            Message::HaveAll => {
                let Some(p) = self.peers.get_mut(&key) else {
                    return;
                };
                if !has_info {
                    p.early_all = true;
                    return;
                }
                let old = std::mem::replace(&mut p.have, Bitfield::full(n));
                for i in old.ones() {
                    self.availability[i] = self.availability[i].saturating_sub(1);
                }
                for i in 0..n {
                    if !old.get(i) {
                        self.availability[i] += 1;
                    }
                }
                self.update_interest(key);
                self.fill_requests(key);
            }
            Message::HaveNone => {}
            Message::Request {
                index,
                begin,
                length,
            } => self.on_request(
                key,
                Req {
                    index,
                    begin,
                    length,
                },
            ),
            Message::Piece { index, begin, data } => self.on_piece(key, index, begin, data, cx),
            Message::Cancel {
                index,
                begin,
                length,
            } => {
                let r = Req {
                    index,
                    begin,
                    length,
                };
                if let Some(p) = self.peers.get_mut(&key) {
                    p.serving.remove(&r);
                }
                if !self.upload_wait.is_empty() {
                    self.upload_wait
                        .retain(|(k, task)| !(*k == key && *task == UploadTask::Block(r)));
                }
            }
            Message::Reject {
                index,
                begin,
                length,
            } => {
                let r = Req {
                    index,
                    begin,
                    length,
                };
                let Some(p) = self.peers.get_mut(&key) else {
                    return;
                };
                let before = p.requests.len();
                p.requests.retain(|(x, _)| *x != r);
                if p.requests.len() != before {
                    self.release(&r);
                }
                if self.peers.get(&key).is_some_and(|p| !p.peer_choking) {
                    self.fill_requests(key);
                }
            }
            Message::AllowedFast(i) => {
                let accepted = self
                    .peers
                    .get_mut(&key)
                    .is_some_and(|p| add_allowed_fast(&mut p.allowed_fast, i, n, has_info));
                if accepted {
                    self.fill_requests(key);
                }
            }
            Message::Port(port) => {
                if let Some(p) = self.peers.get(&key) {
                    if port != 0 {
                        cx.dht_ping.push(SocketAddr::new(p.addr.ip(), port));
                    }
                }
            }
            Message::HashRequest(r) => self.on_hash_request(key, r),
            Message::Hashes { req, hashes } => self.on_hashes(key, req, &hashes),
            Message::HashReject(r) => self.on_hash_reject(key, r),
            Message::Suggest(_) | Message::Unknown { .. } => {}
            Message::Extended { id, payload } => self.on_extended(key, id, &payload, cx),
        }
    }

    fn on_request(&mut self, key: u64, r: Req) {
        let Some(info) = self.info.clone() else {
            return;
        };
        if self.storage.is_none() {
            return;
        }
        let Some(p) = self.peers.get_mut(&key) else {
            return;
        };
        let valid = (r.index as usize) < info.num_pieces()
            && r.length > 0
            && r.length <= 128 * 1024
            && u64::from(r.begin) + u64::from(r.length)
                <= u64::from(info.piece_size(r.index as usize))
            && self.have.get(r.index as usize);
        let allowed = !p.am_choking
            || (p.fast && allowed_fast_for(&self.info_hash, p.addr, info.num_pieces(), r.index));
        if !valid || !allowed || p.serving.len() + p.meta_serving.len() >= MAX_SERVING {
            if p.fast {
                p.send(&Message::Reject {
                    index: r.index,
                    begin: r.begin,
                    length: r.length,
                });
            }
            return;
        }
        if !p.serving.insert(r) {
            return;
        }
        if self.upload_wait.is_empty() && !self.upload_limited() {
            self.start_read(key, r); // no limit: no queue
        } else {
            self.upload_wait.push_back((key, UploadTask::Block(r)));
            self.pump_uploads();
        }
    }

    /// Starts the reads of queued requests (blocks and metadata) while the upload limits allow.
    fn pump_uploads(&mut self) {
        while let Some(&(key, task)) = self.upload_wait.front() {
            if !self.may_upload() {
                return; // the next tick refills
            }
            self.upload_wait.pop_front();
            match task {
                UploadTask::Block(r) => {
                    if !self.peers.get(&key).is_some_and(|p| p.serving.contains(&r)) {
                        continue; // cancelled or choked meanwhile
                    }
                    self.start_read(key, r);
                }
                UploadTask::Metadata(piece) => {
                    if !self
                        .peers
                        .get(&key)
                        .is_some_and(|p| p.meta_serving.contains(&piece))
                    {
                        continue;
                    }
                    self.start_metadata(key, piece);
                }
            }
        }
    }

    /// Sends a metadata piece from the info dictionary through the upload budget.
    fn start_metadata(&mut self, key: u64, piece: u32) {
        let payload = match self.info.as_ref() {
            Some(info) => {
                let raw = info.raw();
                let start = piece as usize * METADATA_PIECE;
                if start >= raw.len() {
                    None
                } else {
                    let end = (start + METADATA_PIECE).min(raw.len());
                    let reply = MetadataMsg::Data {
                        piece,
                        total_size: raw.len() as u32,
                        data: raw[start..end].to_vec(),
                    };
                    Some((reply.encode(), (end - start) as u64))
                }
            }
            None => None,
        };
        let Some((payload, bytes)) = payload else {
            if let Some(p) = self.peers.get_mut(&key) {
                p.meta_serving.remove(&piece);
            }
            return;
        };
        self.up.take(bytes);
        self.rates.up_take(bytes);
        if let Some(p) = self.peers.get_mut(&key) {
            p.meta_serving.remove(&piece);
            if p.ut_metadata != 0 {
                let id = p.ut_metadata;
                p.send(&Message::Extended { id, payload });
            }
        }
    }

    /// Reads a requested block on the pool; it is sent from there.
    fn start_read(&mut self, key: u64, r: Req) {
        let (Some(info), Some(storage)) = (self.info.as_ref(), self.storage.clone()) else {
            return;
        };
        self.up.take(u64::from(r.length));
        self.rates.up_take(u64::from(r.length));
        let me = self.me.clone();
        let off = info.piece_offset(r.index as usize) + u64::from(r.begin);
        let job = Box::new(move || {
            let data = storage.read(off, r.length as usize);
            if let Some(t) = me.upgrade() {
                t.with(|st, _| st.send_block(key, r, data));
            }
        });
        if self.pool.try_execute(job).is_err() {
            if let Some(p) = self.peers.get_mut(&key) {
                p.serving.remove(&r);
            }
        }
    }

    fn send_block(&mut self, key: u64, r: Req, data: std::io::Result<Vec<u8>>) {
        let Some(p) = self.peers.get_mut(&key) else {
            return;
        };
        if !p.serving.remove(&r) {
            return; // cancelled, or choked meanwhile
        }
        match data {
            Ok(d) => {
                let len = d.len() as u64;
                p.send(&Message::Piece {
                    index: r.index,
                    begin: r.begin,
                    data: d,
                });
                p.uploaded += len;
                p.ul_round += len;
                self.uploaded += len;
            }
            Err(_) => {
                if p.fast {
                    p.send(&Message::Reject {
                        index: r.index,
                        begin: r.begin,
                        length: r.length,
                    });
                }
            }
        }
    }

    fn on_piece(&mut self, key: u64, index: u32, begin: u32, data: Vec<u8>, cx: &mut Cx) {
        let Some(info) = self.info.clone() else {
            return;
        };
        let r = Req {
            index,
            begin,
            length: data.len() as u32,
        };
        let now = Instant::now();
        let ip = {
            let Some(p) = self.peers.get_mut(&key) else {
                return;
            };
            // Only a block asked of this peer, at its offset and length, is taken: anything
            // else (unasked, or of another length) would let a peer fill blocks it was never
            // given, or write past them.
            let before = p.requests.len();
            p.requests.retain(|(x, _)| *x != r);
            if p.requests.len() == before {
                return;
            }
            p.last_piece = now;
            p.downloaded += data.len() as u64;
            p.dl_round += data.len() as u64;
            p.addr.ip()
        };
        self.downloaded += data.len() as u64;
        let Some(pd) = self.downloading.get_mut(&index) else {
            self.fill_requests(key);
            return;
        };
        let b = (begin / BLOCK_SIZE) as usize;
        let size = info.piece_size(index as usize);
        if begin % BLOCK_SIZE != 0
            || b >= pd.blocks.len()
            || u64::from(begin) + data.len() as u64 > u64::from(size)
        {
            self.fill_requests(key);
            return;
        }
        if pd.blocks[b] != 2 {
            pd.buf[begin as usize..begin as usize + data.len()].copy_from_slice(&data);
            pd.blocks[b] = 2;
            pd.received += 1;
            pd.contributors.insert(ip);
            // Endgame: cancel the same block asked of others.
            if pd.req_count[b] > 1 {
                for (k, op) in &mut self.peers {
                    if *k == key {
                        continue;
                    }
                    let before = op.requests.len();
                    op.requests.retain(|(x, _)| *x != r);
                    if op.requests.len() != before {
                        op.send(&Message::Cancel {
                            index,
                            begin,
                            length: r.length,
                        });
                    }
                }
            }
        }
        let done = self
            .downloading
            .get(&index)
            .is_some_and(|pd| pd.received == pd.blocks.len());
        if done {
            if let Some(pd) = self.downloading.remove(&index) {
                self.verify_and_write(index, pd.buf, pd.contributors, cx);
            }
        }
        self.fill_requests(key);
    }

    /// Checks a downloaded piece and writes it; `contributors` sent its blocks, and answer
    /// for it if it fails.
    fn verify_and_write(
        &mut self,
        index: u32,
        buf: Vec<u8>,
        contributors: HashSet<IpAddr>,
        cx: &mut Cx,
    ) {
        let (Some(info), Some(storage)) = (self.info.clone(), self.storage.clone()) else {
            return;
        };
        self.verifying.insert(index);
        let me = self.me.clone();
        let layers = self.layers.clone();
        // Counted against `Limits::disk_queue_bytes` until the piece is written (or dropped).
        let queued = self.gate.queue_disk(buf.len() as u64);
        let job = Box::new(move || {
            let _queued = queued;
            let ok = info.verify_piece_with(&layers, index as usize, &buf);
            let res = if ok {
                storage
                    .write(info.piece_offset(index as usize), &buf)
                    .map(|()| true)
            } else {
                Ok(false)
            };
            if let Some(t) = me.upgrade() {
                t.with(|st, cx| st.piece_done(index, res, contributors, cx));
            }
        });
        // A piece downloaded whole is work admitted already: resumed, it is not refused for a
        // full queue (`Pool::resume`), so the data is not thrown away and fetched again. One
        // job per piece (`verifying`). Refused only by a pool shut down.
        if self.pool.resume(job).is_err() {
            self.verifying.remove(&index);
            cx.events
                .push(TorrentEvent::Error("disk pool refused a piece".into()));
        }
    }

    fn piece_done(
        &mut self,
        index: u32,
        res: std::io::Result<bool>,
        contributors: HashSet<IpAddr>,
        cx: &mut Cx,
    ) {
        self.verifying.remove(&index);
        if let Some(url) = self.ws_verifying.remove(&index) {
            if matches!(res, Ok(false)) {
                self.web_seed_failed(&url, format!("piece {index} failed its hash check"), cx);
            }
        }
        match res {
            Ok(true) => {
                if self.have.get(index as usize) {
                    return;
                }
                self.have.set(index as usize, true);
                self.resume_gen += 1;
                cx.events.push(TorrentEvent::PieceVerified(index));
                self.wake_readers(cx);
                let keys: Vec<u64> = self.peers.keys().copied().collect();
                for k in &keys {
                    if let Some(p) = self.peers.get_mut(k) {
                        p.send(&Message::Have(index));
                    }
                }
                for k in keys {
                    self.update_interest(k);
                    self.fill_requests(k);
                }
                if self.have.is_full() {
                    if self.status != TorrentStatus::Paused {
                        self.status = TorrentStatus::Seeding;
                    }
                    self.completed_in_session = true;
                    cx.events.push(TorrentEvent::Completed);
                    cx.announce = Some(crate::tracker::Event::Completed);
                    // Seeders do not keep connections to other seeders.
                    let seeds: Vec<u64> = self
                        .peers
                        .iter()
                        .filter(|(_, p)| p.have.is_full())
                        .map(|(k, _)| *k)
                        .collect();
                    for k in seeds {
                        self.remove_peer(k, cx);
                    }
                    self.cv_notify();
                }
            }
            Ok(false) => {
                self.hash_fails += 1;
                cx.events.push(TorrentEvent::HashFailed(index));
                self.blame(&contributors, cx);
                let keys: Vec<u64> = self.peers.keys().copied().collect();
                for k in keys {
                    self.fill_requests(k);
                }
            }
            Err(e) => {
                cx.events
                    .push(TorrentEvent::Error(format!("writing piece {index}: {e}")));
                self.status = TorrentStatus::Error;
            }
        }
    }

    /// Whether `ip` is banned for sending pieces that failed their hash check.
    fn is_banned(&self, ip: IpAddr) -> bool {
        self.strikes.get(&ip).is_some_and(|&n| n >= HASH_STRIKES)
    }

    /// A piece the peers at `contributors` sent failed its hash check: a sole sender is
    /// banned at once, each of several gets a strike (banned at [`HASH_STRIKES`]). A banned
    /// address is disconnected and neither dialed nor accepted again.
    fn blame(&mut self, contributors: &HashSet<IpAddr>, cx: &mut Cx) {
        let add = if contributors.len() == 1 {
            HASH_STRIKES
        } else {
            1
        };
        for &ip in contributors {
            if !self.strikes.contains_key(&ip) {
                if self.strike_order.len() >= MAX_BANNED {
                    if let Some(old) = self.strike_order.pop_front() {
                        self.strikes.remove(&old);
                    }
                }
                self.strike_order.push_back(ip);
            }
            let n = self.strikes.entry(ip).or_insert(0);
            *n = n.saturating_add(add).min(HASH_STRIKES);
            if *n >= HASH_STRIKES {
                let keys: Vec<u64> = self
                    .peers
                    .iter()
                    .filter(|(_, p)| p.addr.ip() == ip)
                    .map(|(k, _)| *k)
                    .collect();
                for k in keys {
                    self.remove_peer(k, cx);
                }
            }
        }
    }

    fn on_extended(&mut self, key: u64, id: u8, payload: &[u8], cx: &mut Cx) {
        match id {
            0 => {
                let Ok(h) = ExtendedHandshake::decode(payload) else {
                    return;
                };
                let Some(p) = self.peers.get_mut(&key) else {
                    return;
                };
                p.ut_metadata = h.m.get("ut_metadata").copied().unwrap_or(0);
                p.ut_pex = h.m.get("ut_pex").copied().unwrap_or(0);
                p.metadata_size = h.metadata_size;
                p.client_name = h.v.clone();
                if let Some(q) = h.reqq {
                    p.reqq = (q as usize).clamp(1, 2000);
                }
                if h.p.is_some_and(|x| x != 0) {
                    p.listen_port = h.p;
                }
                if !p.outgoing {
                    if let Some(port) = p.listen_port {
                        let a = SocketAddr::new(p.addr.ip(), port);
                        let now = Instant::now();
                        self.add_known(a, now, PeerSource::Incoming);
                        if let Some(k) = self.known.get_mut(&a) {
                            k.connected = true;
                        }
                    }
                }
                if self.info.is_none() {
                    self.request_metadata(cx);
                }
            }
            UT_METADATA => {
                let Ok(m) = MetadataMsg::decode(payload) else {
                    return;
                };
                self.on_metadata(key, m, cx);
            }
            UT_PEX => {
                if self.private || !self.pex {
                    return;
                }
                let Ok(px) = Pex::decode(payload) else { return };
                let added: Vec<SocketAddr> = px.added.into_iter().take(50).collect();
                self.add_peers(&added, PeerSource::Pex, cx);
            }
            _ => {}
        }
    }

    fn on_metadata(&mut self, key: u64, m: MetadataMsg, cx: &mut Cx) {
        match m {
            MetadataMsg::Request(piece) => {
                let Some(p) = self.peers.get(&key) else {
                    return;
                };
                if p.ut_metadata == 0 {
                    return;
                }
                let id = p.ut_metadata;
                let valid = self
                    .info
                    .as_ref()
                    .is_some_and(|info| (piece as usize) * METADATA_PIECE < info.raw().len());
                if !valid {
                    if let Some(p) = self.peers.get_mut(&key) {
                        let reply = MetadataMsg::Reject(piece);
                        p.send(&Message::Extended {
                            id,
                            payload: reply.encode(),
                        });
                    }
                    return;
                }
                let room = self.peers.get_mut(&key).is_some_and(|p| {
                    if p.meta_serving.contains(&piece)
                        || p.serving.len() + p.meta_serving.len() >= MAX_SERVING
                    {
                        return false;
                    }
                    p.meta_serving.insert(piece);
                    true
                });
                if !room {
                    if let Some(p) = self.peers.get_mut(&key) {
                        let reply = MetadataMsg::Reject(piece);
                        p.send(&Message::Extended {
                            id,
                            payload: reply.encode(),
                        });
                    }
                    return;
                }
                if self.upload_wait.is_empty() && !self.upload_limited() {
                    self.start_metadata(key, piece);
                } else {
                    self.upload_wait
                        .push_back((key, UploadTask::Metadata(piece)));
                    self.pump_uploads();
                }
            }
            MetadataMsg::Data {
                piece,
                total_size,
                data,
            } => {
                let Some(sender) = self.peers.get(&key).map(|p| p.addr.ip()) else {
                    return;
                };
                let (raw, sources) = {
                    let Some(meta) = &mut self.meta else { return };
                    if total_size != meta.size || (piece as usize) >= meta.pieces.len() {
                        return;
                    }
                    // Only the peer this piece was requested from may answer it, and an
                    // accepted piece is never overwritten.
                    if meta
                        .asked
                        .get(&piece)
                        .is_none_or(|(asked, _)| *asked != key)
                        || meta.pieces[piece as usize].is_some()
                    {
                        return;
                    }
                    let want = if (piece as usize) + 1 == meta.pieces.len() {
                        meta.size as usize - piece as usize * METADATA_PIECE
                    } else {
                        METADATA_PIECE
                    };
                    if data.len() != want {
                        return;
                    }
                    meta.pieces[piece as usize] = Some(data);
                    meta.sources[piece as usize] = Some(sender);
                    meta.asked.remove(&piece);
                    if meta.pieces.iter().all(Option::is_some) {
                        let raw: Vec<u8> =
                            meta.pieces.iter().flatten().flatten().copied().collect();
                        let sources: HashSet<IpAddr> =
                            meta.sources.iter().flatten().copied().collect();
                        (Some(raw), sources)
                    } else {
                        (None, HashSet::new())
                    }
                };
                let Some(raw) = raw else {
                    self.request_metadata(cx);
                    return;
                };
                let ok = match self.info_hash_v2 {
                    // A v2-only link: the dictionary's SHA-256 is the hash.
                    Some(v2) if v2.truncated() == self.info_hash => merkle::sha256(&raw) == v2.0,
                    _ => sha1(&raw) == self.info_hash.0,
                };
                if ok {
                    match Info::parse(&raw) {
                        Ok(info) => {
                            self.set_info(info, cx);
                            let keys: Vec<u64> = self.peers.keys().copied().collect();
                            for k in keys {
                                self.update_interest(k);
                            }
                        }
                        Err(e) => {
                            cx.events
                                .push(TorrentEvent::Error(format!("metadata: {e}")));
                            self.meta = None;
                        }
                    }
                } else {
                    self.meta = None; // start over
                    self.blame(&sources, cx);
                }
            }
            MetadataMsg::Reject(piece) => {
                if let Some(meta) = &mut self.meta {
                    if meta
                        .asked
                        .get(&piece)
                        .is_some_and(|(asked, _)| *asked == key)
                    {
                        meta.asked.remove(&piece);
                    }
                }
            }
        }
    }

    fn request_metadata(&mut self, _cx: &mut Cx) {
        if self.info.is_some() {
            return;
        }
        let now = Instant::now();
        if self.meta.is_none() {
            let size = self
                .peers
                .values()
                .filter(|p| p.ut_metadata != 0)
                .find_map(|p| p.metadata_size)
                .filter(|&s| s > 0 && s <= MAX_METADATA);
            let Some(size) = size else { return };
            let pieces = (size as usize).div_ceil(METADATA_PIECE);
            self.meta = Some(MetaDl {
                size,
                pieces: vec![None; pieces],
                sources: vec![None; pieces],
                asked: HashMap::new(),
            });
        }
        let Some(meta) = &mut self.meta else { return };
        meta.asked
            .retain(|_, (_, at)| now.duration_since(*at) < META_TIMEOUT);
        let size = meta.size;
        let mut sources: Vec<u64> = self
            .peers
            .iter()
            .filter(|(_, p)| p.ut_metadata != 0 && p.metadata_size == Some(size))
            .map(|(k, _)| *k)
            .collect();
        if sources.is_empty() {
            return;
        }
        sources.sort_unstable();
        let mut si = crate::rand_u32() as usize;
        for piece in 0..meta.pieces.len() as u32 {
            if meta.pieces[piece as usize].is_some() || meta.asked.contains_key(&piece) {
                continue;
            }
            let k = sources[si % sources.len()];
            si += 1;
            if let Some(p) = self.peers.get_mut(&k) {
                let id = p.ut_metadata;
                p.send(&Message::Extended {
                    id,
                    payload: MetadataMsg::Request(piece).encode(),
                });
                meta.asked.insert(piece, (k, now));
            }
        }
    }

    // ---- periodic -------------------------------------------------------------------------

    pub(crate) fn tick(&mut self, now: Instant, cx: &mut Cx) {
        if !self.running() {
            return;
        }
        // Timeouts, keepalives, snubbing.
        let keys: Vec<u64> = self.peers.keys().copied().collect();
        for k in keys {
            let Some(p) = self.peers.get_mut(&k) else {
                continue;
            };
            if now.duration_since(p.last_recv) > PEER_TIMEOUT {
                self.remove_peer(k, cx);
                continue;
            }
            if now.duration_since(p.last_sent) > KEEPALIVE {
                p.send(&Message::KeepAlive);
            }
            let stale: Vec<Req> = p
                .requests
                .iter()
                .filter(|(_, at)| now.duration_since(*at) > REQUEST_TIMEOUT)
                .map(|(r, _)| *r)
                .collect();
            let snubbed = !p.requests.is_empty() && now.duration_since(p.last_piece) > SNUB;
            if !stale.is_empty() || snubbed {
                let all: Vec<Req> = if snubbed {
                    p.requests.drain(..).map(|(r, _)| r).collect()
                } else {
                    p.requests.retain(|(r, _)| !stale.contains(r));
                    stale
                };
                for r in all {
                    self.release(&r);
                }
            }
            self.fill_requests(k);
        }
        if now.duration_since(self.last_choke) >= CHOKE_INTERVAL {
            self.rechoke(now);
        }
        if self.info.is_none() {
            self.request_metadata(cx);
        }
        if self.pex && !self.private {
            self.send_pex(now);
        }
        self.pump_uploads();
        self.request_layers(now);
        self.web_seed_work(now, cx);
        self.check_seed_limits(now, cx);
        if !self.running() {
            return;
        }
        self.connect_more(now, cx);
    }

    fn check_seed_limits(&mut self, now: Instant, cx: &mut Cx) {
        let seeding = self.status == TorrentStatus::Seeding && self.is_complete();
        if !seeding {
            if let Some(s) = self.seeding_since.take() {
                self.seeding_before += now.duration_since(s);
            }
            return;
        }
        self.seeding_since.get_or_insert(now);
        let SeedLimits { ratio, time } = self.seed_limits;
        let total = self.info.as_ref().map_or(0, |i| i.total_length);
        // Totals across sessions: resume data carries the earlier ones.
        let (up, down) = (
            self.prior_uploaded + self.uploaded,
            self.prior_downloaded + self.downloaded,
        );
        let denom = if down > 0 { down } else { total };
        let ratio_hit = ratio.is_some_and(|r| denom > 0 && up as f64 / denom as f64 >= r);
        let time_hit = time.is_some_and(|t| self.seeding_time(now) >= t);
        if ratio_hit || time_hit {
            cx.events.push(TorrentEvent::SeedLimitReached);
            self.pause(cx);
        }
    }

    // ---- v2 piece layers ----------------------------------------------------------------

    /// The merkle tree of `file` from its piece layer (cached), to answer hash requests.
    fn tree(&mut self, info: &Info, file: usize) -> Option<Arc<MerkleTree>> {
        let f = info.files.get(file)?;
        let root = f.pieces_root?;
        if let Some(t) = self.trees.get(&root) {
            return Some(t.clone());
        }
        let layer = self.layers.get(&root)?;
        let t = Arc::new(MerkleTree::from_layer(
            layer,
            merkle::piece_height(info.piece_length),
            merkle::root_height(f.length),
        ));
        if self.trees.len() >= MAX_TREES {
            self.trees.clear();
        }
        self.trees.insert(root, t.clone());
        Some(t)
    }

    fn reject_hashes(&mut self, key: u64, r: HashRequest) {
        if let Some(p) = self.peers.get_mut(&key) {
            p.send(&Message::HashReject(r));
        }
    }

    /// Answers a hash request: piece-layer hashes from the layer, block hashes of a piece we
    /// have from storage (on the pool). Anything else is rejected.
    fn on_hash_request(&mut self, key: u64, r: HashRequest) {
        let Some(info) = self.info.clone() else {
            return self.reject_hashes(key, r);
        };
        let Some(file) = info.file_of_root(&r.pieces_root) else {
            return self.reject_hashes(key, r);
        };
        let len = info.files[file].length;
        let rh = merkle::root_height(len);
        let ph = merkle::piece_height(info.piece_length);
        let bpp = merkle::blocks_per_piece(info.piece_length);
        let index = u64::from(r.index);
        if r.base_layer >= rh
            || r.proof_layers >= rh - r.base_layer
            || !merkle::valid_range(rh - r.base_layer, index, r.length)
        {
            return self.reject_hashes(key, r);
        }
        let Some(tree) = self.tree(&info, file) else {
            return self.reject_hashes(key, r);
        };
        if r.base_layer == ph {
            let busy = self
                .peers
                .get(&key)
                .is_none_or(|p| p.hash_serving >= MAX_HASH_SERVING);
            if r.length > MAX_SERVED_HASHES || busy || !self.may_upload() {
                return self.reject_hashes(key, r);
            }
            match tree.hashes(index, r.length, r.proof_layers) {
                Some(hashes) => {
                    let bytes = (hashes.len() as u64).saturating_mul(32);
                    self.up.take(bytes);
                    self.rates.up_take(bytes);
                    if let Some(p) = self.peers.get_mut(&key) {
                        p.hash_serving += 1;
                        p.send(&Message::Hashes { req: r, hashes });
                        p.hash_serving = p.hash_serving.saturating_sub(1);
                    }
                }
                None => self.reject_hashes(key, r),
            }
            return;
        }
        let piece = info.file_pieces(file).start as u64 + index / u64::from(bpp);
        let allowed = self.peers.get(&key).is_some_and(|p| {
            p.hash_serving < MAX_HASH_SERVING
                && (!p.am_choking
                    || (p.fast
                        && allowed_fast_for(
                            &self.info_hash,
                            p.addr,
                            info.num_pieces(),
                            piece as u32,
                        )))
        });
        if r.base_layer != 0
            || r.length != bpp
            || r.length > MAX_SERVED_HASHES
            || !allowed
            || !self.may_upload()
            || !self.have.get(piece as usize)
            || self.storage.is_none()
        {
            return self.reject_hashes(key, r);
        }
        let Some(storage) = self.storage.clone() else {
            return;
        };
        let Some(uncles) = tree.uncles(0, index, r.length, r.proof_layers) else {
            return self.reject_hashes(key, r);
        };
        let bytes = (u64::from(bpp) + uncles.len() as u64).saturating_mul(32);
        self.up.take(bytes);
        self.rates.up_take(bytes);
        // The file's bytes of that piece (its tail is padding in the piece space).
        let pl = u64::from(info.piece_length);
        let local = index / u64::from(bpp);
        let n = (len - local * pl).min(pl) as usize;
        let off = info.files[file].offset + local * pl;
        if let Some(p) = self.peers.get_mut(&key) {
            p.hash_serving += 1;
        }
        let me = self.me.clone();
        let job = Box::new(move || {
            let res = storage.read(off, n).map(|d| {
                let mut h = merkle::block_hashes(&d);
                h.resize(bpp as usize, [0; 32]);
                h.extend(uncles);
                h
            });
            if let Some(t) = me.upgrade() {
                t.with(|st, _| st.send_hashes(key, piece as u32, r, res.ok()));
            }
        });
        if self.pool.try_execute(job).is_err() {
            if let Some(p) = self.peers.get_mut(&key) {
                p.hash_serving = p.hash_serving.saturating_sub(1);
            }
            self.reject_hashes(key, r);
        }
    }

    fn send_hashes(&mut self, key: u64, piece: u32, r: HashRequest, hashes: Option<Vec<Hash>>) {
        let num_pieces = self.info.as_deref().map_or(0, Info::num_pieces);
        let Some(p) = self.peers.get_mut(&key) else {
            return;
        };
        p.hash_serving = p.hash_serving.saturating_sub(1);
        let allowed = !p.am_choking
            || (p.fast && allowed_fast_for(&self.info_hash, p.addr, num_pieces, piece));
        match hashes {
            Some(hashes) if allowed => {
                let bytes = (hashes.len() as u64).saturating_mul(32);
                p.send(&Message::Hashes { req: r, hashes });
                p.uploaded += bytes;
                p.ul_round += bytes;
                self.uploaded += bytes;
            }
            _ => p.send(&Message::HashReject(r)),
        }
    }

    /// A chunk of a piece layer asked of `key`, matching `r`: removes it from the asked set.
    fn take_asked(&mut self, key: u64, r: &HashRequest) -> Option<usize> {
        let dl = self.layer_dl.get_mut(&r.pieces_root)?;
        let c = dl
            .asked
            .iter()
            .find(|(_, (k, q, _))| *k == key && q == r)
            .map(|(c, _)| *c)?;
        dl.asked.remove(&c);
        if let Some(p) = self.peers.get_mut(&key) {
            p.hash_asked = p.hash_asked.saturating_sub(1);
        }
        Some(c)
    }

    fn on_hashes(&mut self, key: u64, r: HashRequest, hashes: &[Hash]) {
        let Some(c) = self.take_asked(key, &r) else {
            return; // not asked for: ignored
        };
        let Some(info) = self.info.clone() else {
            return;
        };
        let Some(dl) = self.layer_dl.get_mut(&r.pieces_root) else {
            return;
        };
        let count = r.length as usize;
        if hashes.len() != count + merkle::uncle_count(r.length, r.proof_layers) {
            return;
        }
        let ph = merkle::piece_height(info.piece_length);
        let rh = merkle::root_height(dl.file_len);
        let (nodes, uncles) = hashes.split_at(count);
        if !merkle::verify_hashes(nodes, ph, u64::from(r.index), uncles, &dl.root, rh) {
            if let Some(p) = self.peers.get_mut(&key) {
                p.hash_rejects += 1;
            }
            return;
        }
        let real = (dl.pieces - u64::from(r.index)).min(count as u64) as usize;
        dl.chunks[c] = Some(nodes[..real].to_vec());
        if dl.chunks.iter().all(Option::is_some) {
            let layer: Vec<Hash> = dl.chunks.iter().flatten().flatten().copied().collect();
            let root = dl.root;
            self.layer_dl.remove(&root);
            if self.layers.insert(&info, root, layer) {
                self.resume_gen += 1;
                self.update_blocked();
                let keys: Vec<u64> = self.peers.keys().copied().collect();
                for k in keys {
                    self.update_interest(k);
                    self.fill_requests(k);
                }
            }
        }
        self.request_layers(Instant::now());
    }

    fn on_hash_reject(&mut self, key: u64, r: HashRequest) {
        if self.take_asked(key, &r).is_some() {
            if let Some(p) = self.peers.get_mut(&key) {
                p.hash_rejects += 1;
            }
        }
    }

    /// Asks v2 peers for the piece layers still missing, a chunk of 512 hashes at a time.
    fn request_layers(&mut self, now: Instant) {
        let Some(info) = self.info.clone() else {
            return;
        };
        if !info.has_v2() || self.status == TorrentStatus::Checking {
            return;
        }
        let missing = self.layers.missing(&info);
        if missing.is_empty() {
            self.layer_dl.clear();
            return;
        }
        let pl = u64::from(info.piece_length);
        for f in missing {
            let Some(root) = info.files[f].pieces_root else {
                continue;
            };
            let len = info.files[f].length;
            self.layer_dl.entry(root).or_insert_with(|| {
                let pieces = len.div_ceil(pl);
                LayerDl {
                    root,
                    file: f,
                    file_len: len,
                    pieces,
                    chunks: vec![None; pieces.div_ceil(LAYER_CHUNK) as usize],
                    asked: HashMap::new(),
                }
            });
        }
        // Requests that timed out.
        let mut expired = Vec::new();
        for dl in self.layer_dl.values_mut() {
            dl.asked.retain(|_, (k, _, at)| {
                let keep = now.duration_since(*at) < HASH_TIMEOUT;
                if !keep {
                    expired.push(*k);
                }
                keep
            });
        }
        for k in expired {
            if let Some(p) = self.peers.get_mut(&k) {
                p.hash_asked = p.hash_asked.saturating_sub(1);
                p.hash_rejects += 1;
            }
        }
        let ph = merkle::piece_height(info.piece_length);
        let mut sends: Vec<(u64, HashRequest, Hash, usize)> = Vec::new();
        let mut asked: HashMap<u64, usize> = HashMap::new();
        for dl in self.layer_dl.values() {
            let rh = merkle::root_height(dl.file_len);
            let first = info.file_pieces(dl.file).start;
            for (c, got) in dl.chunks.iter().enumerate() {
                if got.is_some() || dl.asked.contains_key(&c) {
                    continue;
                }
                let index = c as u64 * LAYER_CHUNK;
                let left = dl.pieces - index;
                let count = left.min(LAYER_CHUNK).next_power_of_two() as u32;
                let span = first + index as usize..first + (index + left.min(LAYER_CHUNK)) as usize;
                let mut cands: Vec<u64> = self
                    .peers
                    .iter()
                    .filter(|(k, p)| {
                        // libtorrent does not set the v2 bit in the handshake it answers
                        // with: any peer of a v2 torrent may be asked.
                        p.hash_rejects < 3
                            && p.hash_asked + asked.get(*k).copied().unwrap_or(0) < MAX_HASH_ASKED
                            && span.clone().any(|i| p.have.get(i))
                    })
                    .map(|(k, _)| *k)
                    .collect();
                if cands.is_empty() {
                    continue;
                }
                cands.sort_unstable();
                let k = cands[crate::rand_u32() as usize % cands.len()];
                *asked.entry(k).or_default() += 1;
                let req = HashRequest::new(dl.root, ph, index as u32, count, rh - ph - 1);
                sends.push((k, req, dl.root, c));
            }
        }
        for (k, req, root, c) in sends {
            if let Some(p) = self.peers.get_mut(&k) {
                p.hash_asked += 1;
                p.send(&Message::HashRequest(req));
            }
            if let Some(dl) = self.layer_dl.get_mut(&root) {
                dl.asked.insert(c, (k, req, now));
            }
        }
    }

    // ---- web seeds ----------------------------------------------------------------------

    /// Gives idle web seeds a piece each: one no connected peer has if any, else the first
    /// missing one nobody is fetching.
    fn web_seed_work(&mut self, now: Instant, cx: &mut Cx) {
        if !self.web_wanted
            || self.web_seeds.is_empty()
            || !self.running()
            || self.status != TorrentStatus::Downloading
            || self.gate.disk_full()
        {
            return;
        }
        let Some(info) = self.info.clone() else {
            return;
        };
        let mut active = self.web_seeds.iter().filter(|w| w.piece.is_some()).count();
        for w in 0..self.web_seeds.len() {
            if active >= webseed::MAX_ACTIVE {
                break;
            }
            if self.web_seeds[w].piece.is_some() || self.web_seeds[w].next_try > now {
                continue;
            }
            if !self.may_download() {
                return;
            }
            let free = |st: &Self, i: u32| {
                webseed::can_fetch(&info, i)
                    && st.rank(i) > 0
                    && !st.have.get(i as usize)
                    && !st.downloading.contains_key(&i)
                    && !st.verifying.contains(&i)
                    && !st.blocked.get(i as usize)
                    && !st.web_busy(i)
                    && !st.ws_verifying.contains_key(&i)
            };
            let n = info.num_pieces() as u32;
            let urgent = (0..n)
                .filter(|&i| free(self, i) && self.rank(i) >= RANK_WINDOW)
                .max_by_key(|&i| (self.rank(i), std::cmp::Reverse(i)));
            let top = if self.sequential {
                (0..n)
                    .filter(|&i| free(self, i))
                    .map(|i| self.rank(i))
                    .max()
            } else {
                None
            };
            let pick = urgent
                .or_else(|| {
                    // A sequential download: the first free piece of the highest rank.
                    top.and_then(|t| (0..n).find(|&i| free(self, i) && self.rank(i) == t))
                })
                .or_else(|| {
                    (0..n).find(|&i| free(self, i) && self.availability.get(i as usize) == Some(&0))
                })
                .or_else(|| (0..n).find(|&i| free(self, i)));
            let Some(i) = pick else { return };
            let ws = &mut self.web_seeds[w];
            ws.piece = Some(i);
            active += 1;
            let fetch = webseed::plan(&ws.url, &info, i);
            self.took_download(u64::from(info.piece_size(i as usize)));
            cx.web.push(fetch);
        }
    }

    pub(crate) fn web_seed_done(
        &mut self,
        url: &str,
        piece: u32,
        res: Result<Vec<u8>, String>,
        cx: &mut Cx,
    ) {
        let Some(ws) = self.web_seeds.iter_mut().find(|w| w.url == url) else {
            return;
        };
        if ws.piece == Some(piece) {
            ws.piece = None;
        }
        match res {
            Ok(buf) => {
                ws.fails = 0;
                ws.last_error = None;
                ws.downloaded += buf.len() as u64;
                self.downloaded += buf.len() as u64;
                if self.running()
                    && !self.have.get(piece as usize)
                    && !self.verifying.contains(&piece)
                {
                    self.ws_verifying.insert(piece, url.to_owned());
                    self.verify_and_write(piece, buf, HashSet::new(), cx);
                }
            }
            Err(e) => self.web_seed_failed(url, e, cx),
        }
        self.web_seed_work(Instant::now(), cx);
    }

    fn web_seed_failed(&mut self, url: &str, error: String, cx: &mut Cx) {
        let Some(ws) = self.web_seeds.iter_mut().find(|w| w.url == url) else {
            return;
        };
        ws.fails += 1;
        ws.last_error = Some(error.clone());
        let backoff = Duration::from_secs(5)
            .saturating_mul(1 << ws.fails.min(8))
            .min(WEB_SEED_BACKOFF_MAX);
        ws.next_try = Instant::now() + backoff;
        cx.events.push(TorrentEvent::WebSeedError {
            url: url.to_owned(),
            error,
        });
    }

    fn send_pex(&mut self, now: Instant) {
        let current: HashSet<SocketAddr> = self
            .peers
            .values()
            .map(Peer::listen_addr)
            .filter(|a| a.port() != 0)
            .collect();
        for p in self.peers.values_mut() {
            if p.ut_pex == 0 || now.duration_since(p.last_pex) < PEX_INTERVAL {
                continue;
            }
            let me = p.listen_addr();
            let added: Vec<SocketAddr> = current
                .iter()
                .filter(|a| **a != me && !p.pex_sent.contains(a))
                .take(50)
                .copied()
                .collect();
            let dropped: Vec<SocketAddr> = p
                .pex_sent
                .iter()
                .filter(|a| !current.contains(a))
                .take(50)
                .copied()
                .collect();
            if added.is_empty() && dropped.is_empty() {
                continue; // nothing to say: the minute starts with the first message
            }
            p.last_pex = now;
            for a in &added {
                p.pex_sent.insert(*a);
            }
            for a in &dropped {
                p.pex_sent.remove(a);
            }
            let id = p.ut_pex;
            p.send(&Message::Extended {
                id,
                payload: Pex { added, dropped }.encode(),
            });
        }
    }

    /// Pauses: drops every connection.
    pub(crate) fn pause(&mut self, cx: &mut Cx) {
        if self.status == TorrentStatus::Paused {
            return;
        }
        if let Some(s) = self.seeding_since.take() {
            self.seeding_before += Instant::now().duration_since(s);
        }
        self.status = TorrentStatus::Paused;
        self.upload_wait.clear();
        let keys: Vec<u64> = self.peers.keys().copied().collect();
        for k in keys {
            self.remove_peer(k, cx);
        }
        for k in self.known.values_mut() {
            k.connecting = None;
        }
        cx.announce = Some(crate::tracker::Event::Stopped);
        self.resume_gen += 1;
        self.save_now = Some(Instant::now());
        cx.events
            .push(TorrentEvent::StateChanged(TorrentStatus::Paused));
    }

    /// Resumes a paused torrent.
    pub(crate) fn resume(&mut self, cx: &mut Cx) {
        if self.status != TorrentStatus::Paused {
            return;
        }
        self.status = if self.info.is_none() {
            TorrentStatus::FetchingMetadata
        } else if self.have.is_full() {
            TorrentStatus::Seeding
        } else {
            TorrentStatus::Downloading
        };
        for t in &mut self.trackers {
            t.next = Instant::now();
            t.started = false;
        }
        for k in self.known.values_mut() {
            k.next_try = Instant::now();
        }
        self.resume_gen += 1;
        self.save_now = Some(Instant::now());
        cx.events.push(TorrentEvent::StateChanged(self.status));
        self.connect_more(Instant::now(), cx);
    }

    // ---- state for the caller -------------------------------------------------------------

    pub(crate) fn tracker_states(&self) -> Vec<TrackerState> {
        self.trackers
            .iter()
            .map(|t| TrackerState {
                url: t.url.clone(),
                info_hash: t.info_hash,
                last: t.last,
                next: t.next,
                interval: t.interval,
                updating: t.busy,
                announces: t.announces,
                fails: t.fails,
                last_error: t.last_error.clone(),
                peers: t.peers,
                seeders: t.seeders,
                leechers: t.leechers,
            })
            .collect()
    }

    pub(crate) fn web_seed_states(&self) -> Vec<WebSeedState> {
        let now = Instant::now();
        self.web_seeds
            .iter()
            .map(|w| WebSeedState {
                url: w.url.clone(),
                piece: w.piece,
                downloaded: w.downloaded,
                fails: w.fails,
                last_error: w.last_error.clone(),
                retry_in: (w.next_try > now).then(|| w.next_try - now),
            })
            .collect()
    }

    /// Checks the data again in place: the peers go (they were told what was had), the pieces
    /// had are read back and checked, then the torrent goes on as it was (paused or not).
    /// `false` while a check runs or before the info dictionary.
    pub(crate) fn recheck(&mut self, cx: &mut Cx) -> bool {
        let Some(info) = self.info.clone() else {
            return false;
        };
        if self.checking || self.storage.is_none() {
            return false;
        }
        let keys: Vec<u64> = self.peers.keys().copied().collect();
        for k in keys {
            self.remove_peer(k, cx);
        }
        let now = Instant::now();
        for k in self.known.values_mut() {
            k.next_try = now;
        }
        self.downloading.clear();
        self.upload_wait.clear();
        for w in &mut self.web_seeds {
            w.piece = None;
        }
        self.seed_mode = false;
        self.resume = None;
        self.have = Bitfield::new(info.num_pieces());
        self.start_check_with(true, cx);
        true
    }

    // ---- fast resume ----------------------------------------------------------------------

    /// A verified piece is being written.
    pub(crate) fn writes_in_flight(&self) -> bool {
        !self.verifying.is_empty()
    }

    /// Bytes uploaded and downloaded across sessions.
    pub(crate) fn totals(&self) -> (u64, u64) {
        (
            self.prior_uploaded + self.uploaded,
            self.prior_downloaded + self.downloaded,
        )
    }

    /// What resume data records now, without the file stamps (`None` while a check runs: the
    /// bitfield is not known yet), with the storage to stamp the files from and the
    /// generation saved. `paused`: the state to record instead of the current one.
    pub(crate) fn resume_snapshot(&self, paused: Option<bool>) -> Option<ResumeSnapshot> {
        if self.checking {
            return None;
        }
        // No write can follow (until resumed): every file is as the bitfield says.
        let clean = !self.running() && self.verifying.is_empty();
        let mut peers: Vec<SocketAddr> = self
            .peers
            .values()
            .map(Peer::listen_addr)
            .filter(|a| a.port() != 0)
            .collect();
        for (a, k) in &self.known {
            if peers.len() >= resume::MAX_PEERS {
                break;
            }
            if !k.banned && k.failures < 3 && !peers.contains(a) {
                peers.push(*a);
            }
        }
        let mut trackers: Vec<String> = Vec::new();
        for t in &self.trackers {
            if !trackers.contains(&t.url) {
                trackers.push(t.url.clone());
            }
        }
        let r = ResumeData {
            info_hash: self.info_hash,
            info_hash_v2: self.info_hash_v2,
            name: self.name.clone(),
            info: self.info.clone(),
            pieces: self.info.as_ref().map(|_| self.have.as_bytes().to_vec()),
            layers: Vec::new(),
            held: self.layers.clone(),
            files: None,
            clean,
            paused: paused.unwrap_or(self.status == TorrentStatus::Paused),
            peers,
            trackers,
            url_list: self.url_list.clone(),
            uploaded: self.prior_uploaded + self.uploaded,
            downloaded: self.prior_downloaded + self.downloaded,
            seeding_time: self.seeding_time(Instant::now()),
            rate_limits: self.rate_limits(),
            seed_limits: self.seed_limits,
        };
        Some((r, self.storage.clone(), self.resume_gen))
    }
}

fn allowed_fast_for(ih: &InfoHash, addr: SocketAddr, n: usize, index: u32) -> bool {
    match addr.ip() {
        IpAddr::V4(ip) => allowed_fast_set(ih, ip, n as u32, ALLOWED_FAST).contains(&index),
        IpAddr::V6(_) => false,
    }
}

/// Records one peer's AllowedFast index if it is meaningful and within the fast-set bound.
/// A peer that sends it before the info dictionary cannot make us retain an unbounded set.
fn add_allowed_fast(set: &mut HashSet<u32>, index: u32, n: usize, has_info: bool) -> bool {
    has_info && (index as usize) < n && set.len() < ALLOWED_FAST && set.insert(index)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_left_matches_piece_sizes() {
        let payload = vec![7u8; 10];
        let mi = crate::metainfo::Builder::new("left.bin")
            .piece_length(4)
            .build_bytes(&payload)
            .unwrap();
        let info = mi.info;
        assert_eq!(info.num_pieces(), 3);
        for bits in 0..8usize {
            let mut have = Bitfield::new(3);
            for i in 0..3 {
                have.set(i, bits & (1 << i) != 0);
            }
            let slow: u64 = (0..info.num_pieces())
                .filter(|&p| !have.get(p))
                .map(|p| u64::from(info.piece_size(p)))
                .sum();
            assert_eq!(bytes_left(&info, &have), slow, "bits {bits:03b}");
        }
    }

    #[test]
    fn allowed_fast_requires_info_and_is_bounded() {
        let mut set = HashSet::new();
        assert!(!add_allowed_fast(&mut set, 0, 100, false));
        assert!(set.is_empty());
        for i in 0..ALLOWED_FAST * 2 {
            add_allowed_fast(&mut set, i as u32, 100, true);
        }
        assert_eq!(set.len(), ALLOWED_FAST);
        assert!(!add_allowed_fast(&mut set, 99, 100, true));
    }

    /// X-2302b4f4a1: only the same host may replace a peer whose asserted id matches
    /// an existing one — the peer coming back or the simultaneous-dial tie-break. A
    /// match from a different address is refused whatever the ids say.
    #[test]
    fn matched_peer_replacement_requires_the_same_host() {
        use std::net::{IpAddr, Ipv4Addr};
        let a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let low = [1u8; 20];
        let high = [2u8; 20];
        // The peer come back: same direction, same host.
        assert!(TorrentState::replaces_matched_peer(
            false, a, &low, &high, false, a
        ));
        assert!(TorrentState::replaces_matched_peer(
            true, a, &low, &high, true, a
        ));
        // The simultaneous dial: opposite directions, same host, the lower peer ID's
        // side keeps the connection it started.
        assert!(TorrentState::replaces_matched_peer(
            false, a, &low, &high, true, a
        ));
        assert!(!TorrentState::replaces_matched_peer(
            true, a, &low, &high, false, a
        ));
        // Same direction, different host: refused.
        assert!(!TorrentState::replaces_matched_peer(
            true, a, &low, &high, true, b
        ));
        assert!(!TorrentState::replaces_matched_peer(
            false, a, &low, &high, false, b
        ));
        // The impersonation (X-2302b4f4a1): opposite directions, different host —
        // refused whatever the ids say.
        assert!(!TorrentState::replaces_matched_peer(
            true, a, &low, &high, false, b
        ));
        assert!(!TorrentState::replaces_matched_peer(
            false, a, &low, &high, true, b
        ));
        assert!(!TorrentState::replaces_matched_peer(
            true, a, &high, &low, false, b
        ));
        assert!(!TorrentState::replaces_matched_peer(
            false, a, &high, &low, true, b
        ));
    }
}
