//! The server: [`WebDav`], an [`akio_http::Service`] answering RFC 4918's methods, with access
//! control (RFC 3744), versioning (RFC 3253's core), SEARCH (RFC 5323) and quotas (RFC 4331).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use akio_http::files::MimeTypes;
use akio_http::message::{format_http_date, reason};
use akio_http::{
    BodyEvent, BodyMode, Context, Detached, FileBody, Method, Request, Response, Service,
    parse_http_date,
};

use crate::acl::{self, Ace, AclStore, Privilege};
use crate::fs::{Content, FileSystem, Metadata};
use crate::listing::{Answer, Listing, STREAM_MIN};
use crate::lock::{
    Cond, Lock, LockError, LockSystem, Locks, MemLocks, NewLock, parse_if, parse_timeout,
};
use crate::path::{DavPath, PathError, normalize_prefix, uri_path};
use crate::props::{MAX_PROPPATCH_OPS, Patch, PropStore};
use crate::region::{Region, Regions};
use crate::run::{Given, Runner, busy};
use crate::search::{self, Select, Subject};
use crate::state::{Parts, StateFile};
use crate::version::VersionStore;
use crate::xml::{self, DAV, Element, Name, escape};

pub(crate) const ALLOW: &str = "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, COPY, MOVE, PROPFIND, \
     PROPPATCH, LOCK, UNLOCK, ACL, SEARCH, REPORT, VERSION-CONTROL, CHECKOUT, CHECKIN, UNCHECKOUT, \
     UPDATE, LABEL, MERGE, MKWORKSPACE, MKACTIVITY, BASELINE-CONTROL";

/// The live properties `allprop` and `propname` return.
const LIVE: [&str; 8] = [
    "resourcetype",
    "creationdate",
    "getlastmodified",
    "getcontentlength",
    "getcontenttype",
    "getetag",
    "supportedlock",
    "lockdiscovery",
];

/// Live properties returned only when asked for by name.
const LIVE_NAMED: [&str; 36] = [
    "quota-available-bytes",
    "quota-used-bytes",
    "owner",
    "acl",
    "current-user-privilege-set",
    "supported-privilege-set",
    "acl-restrictions",
    "inherited-acl-set",
    "principal-collection-set",
    "current-user-principal",
    "checked-in",
    "checked-out",
    "auto-version",
    "version-history",
    "version-name",
    "predecessor-set",
    "successor-set",
    "supported-report-set",
    "supported-query-grammar-set",
    "supported-method-set",
    "supported-live-property-set",
    "merge-set",
    "auto-merge-set",
    "activity-set",
    "workspace",
    "workspace-checkout-set",
    "version-controlled-configuration",
    "checkout-set",
    "label-name-set",
    "version-set",
    "root-version",
    "version-controlled-binding-set",
    "baseline-collection",
    "baseline-controlled-collection",
    "activity-version-set",
    "activity-checkout-set",
];

/// Every live property name this server knows.
pub(crate) fn all_live_names() -> Vec<&'static str> {
    LIVE.iter().chain(LIVE_NAMED.iter()).copied().collect()
}

pub(crate) fn is_live(n: &Name) -> bool {
    n.ns == DAV && (LIVE.contains(&n.local.as_str()) || LIVE_NAMED.contains(&n.local.as_str()))
}

/// Decides who a request comes from: `Ok(None)` for no credentials, `Ok(Some(user))` for
/// valid ones, `Err(())` for credentials that are wrong (answered 401).
type Authenticator = dyn Fn(&Request) -> Result<Option<String>, ()> + Send + Sync;

/// Names who sends a request, as the authentication in front of the server knows them.
type PrincipalFn = dyn Fn(&Context) -> Option<String> + Send + Sync;

/// Told of each `PUT` that got as far as writing: its path, the body's bytes taken, and the
/// error it ended with (`None`: it replaced the file).
type PutHook = dyn Fn(&DavPath, u64, Option<&io::Error>) + Send + Sync;

/// Hides member names (one path segment).
type HideFn = dyn Fn(&str) -> bool + Send + Sync;

/// A WebDAV server over a [`FileSystem`].
///
/// It is an [`akio_http::Service`]: serve it alone (`akio_http::serve(dav)`) or under a
/// router (`Router::new().fallback(dav)`, with [`prefix`](WebDav::prefix) set to where it is
/// mounted). Requests run on the engine's logical pool, since the file system may block;
/// [`handle`](WebDav::handle) answers a request on the calling thread.
///
/// - RFC 4918 classes 1 and 2: properties, collections, `COPY`/`MOVE`, write locks.
/// - `PUT` bodies are streamed into the file system ([`FileSystem::create_writer`]) and
///   replace the file only once complete; [`max_put_bytes`](WebDav::max_put_bytes) bounds them.
/// - Access control (RFC 3744): [`authenticate`](WebDav::authenticate) or
///   [`basic_auth`](WebDav::basic_auth) names the user, ACLs (the `ACL` method,
///   [`set_acl`](WebDav::set_acl), [`default_acl`](WebDav::default_acl)) decide.
/// - Versioning (RFC 3253's core): `VERSION-CONTROL`, `CHECKOUT`, `CHECKIN`, `UNCHECKOUT`,
///   the `DAV:version-tree` report, versions at `?version=N`, automatic versions on `PUT`.
/// - `SEARCH` (RFC 5323) with `DAV:basicsearch`; quota properties (RFC 4331).
/// - [`persist`](WebDav::persist) keeps locks, dead properties, ACLs and versions in a
///   directory across restarts; without it they live as long as the value.
#[derive(Clone)]
pub struct WebDav {
    inner: Arc<Inner>,
}

pub(crate) struct Inner {
    pub(crate) fs: Arc<dyn FileSystem>,
    pub(crate) prefix: String,
    pub(crate) locks: Locks,
    pub(crate) props: Arc<PropStore>,
    pub(crate) acls: AclStore,
    pub(crate) versions: Arc<VersionStore>,
    pub(crate) state: Option<Arc<StateFile>>,
    pub(crate) regions: Arc<Regions>,
    pub(crate) pool: Option<Given>,
    pub(crate) read_only: bool,
    pub(crate) hide: Option<Arc<HideFn>>,
    pub(crate) browse: bool,
    pub(crate) max_xml: Option<u64>,
    pub(crate) max_responses: usize,
    pub(crate) extensions: bool,
    pub(crate) principal: Option<Arc<PrincipalFn>>,
    pub(crate) on_put: Option<Arc<PutHook>>,
    pub(crate) on_refused: Option<Arc<dyn Fn() + Send + Sync>>,
    pub(crate) mime: Arc<MimeTypes>,
    pub(crate) default_timeout: Duration,
    pub(crate) max_timeout: Duration,
    pub(crate) infinite_depth: bool,
    pub(crate) auth: Option<Arc<Authenticator>>,
    pub(crate) realm: String,
    pub(crate) principals: String,
    pub(crate) auto_version: bool,
    pub(crate) max_put: Option<u64>,
    pub(crate) max_ranges: usize,
    pub(crate) search_content_max: u64,
    pub(crate) max_auth_failures: usize,
    pub(crate) auth_failures: Mutex<AuthLimiter>,
}

impl std::fmt::Debug for WebDav {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let i = &self.inner;
        f.debug_struct("WebDav")
            .field("prefix", &i.prefix)
            .field("default_timeout", &i.default_timeout)
            .field("max_timeout", &i.max_timeout)
            .field("infinite_depth", &i.infinite_depth)
            .field("auth", &i.auth.is_some())
            .field("persist", &i.state.is_some())
            .field("auto_version", &i.auto_version)
            .finish_non_exhaustive()
    }
}

/// The bound of a `PUT` body gathered in memory when `max_put_bytes` sets none.
pub(crate) const MEMORY_PUT_BYTES: u64 = 64 << 20;
/// The default bound on resources one `PROPFIND` or report walks and answers for.
const DEFAULT_MAX_RESPONSES: usize = 10_000;
/// Default failed authentication attempts before per-source / per-username backoff kicks in.
const DEFAULT_MAX_AUTH_FAILURES: usize = 5;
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
    fn retry_after(&mut self, now: Instant) -> Option<Duration> {
        if now.saturating_duration_since(self.last) >= AUTH_FAIL_WINDOW {
            self.failures = 0;
            self.blocked_until = None;
        }
        self.blocked_until
            .and_then(|until| until.checked_duration_since(now))
            .filter(|d| !d.is_zero())
    }
}

#[derive(Default)]
pub(crate) struct AuthLimiter {
    sources: HashMap<IpAddr, AuthFail>,
    users: HashMap<String, AuthFail>,
}

fn note_auth_failure<K: Eq + std::hash::Hash + Clone>(
    map: &mut HashMap<K, AuthFail>,
    key: K,
    now: Instant,
    threshold: usize,
) {
    if !map.contains_key(&key) && map.len() >= MAX_AUTH_FAIL_KEYS {
        let idle = map
            .iter()
            .filter(|(_, s)| s.blocked_until.is_none_or(|until| now >= until))
            .min_by_key(|(_, s)| s.last)
            .map(|(k, _)| k.clone());
        let victim = idle.or_else(|| {
            map.iter()
                .min_by_key(|(_, s)| s.last)
                .map(|(k, _)| k.clone())
        });
        if let Some(victim) = victim {
            map.remove(&victim);
        }
    }
    let s = map.entry(key).or_insert(AuthFail {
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

impl AuthLimiter {
    fn retry_after(
        &mut self,
        now: Instant,
        peer: Option<IpAddr>,
        user: Option<&str>,
    ) -> Option<Duration> {
        let mut wait: Option<Duration> = None;
        if let Some(ip) = peer {
            if let Some(d) = self.sources.get_mut(&ip).and_then(|s| s.retry_after(now)) {
                wait = Some(wait.map_or(d, |w| w.max(d)));
            }
        }
        if let Some(u) = user {
            if let Some(d) = self.users.get_mut(u).and_then(|s| s.retry_after(now)) {
                wait = Some(wait.map_or(d, |w| w.max(d)));
            }
        }
        wait
    }

    fn note_failure(
        &mut self,
        now: Instant,
        peer: Option<IpAddr>,
        user: Option<&str>,
        threshold: usize,
    ) {
        if let Some(ip) = peer {
            note_auth_failure(&mut self.sources, ip, now, threshold);
        }
        if let Some(u) = user {
            note_auth_failure(&mut self.users, u.to_owned(), now, threshold);
        }
    }

    fn note_success(&mut self, peer: Option<IpAddr>, user: &str) {
        if let Some(ip) = peer {
            self.sources.remove(&ip);
        }
        self.users.remove(user);
    }
}

fn basic_username(req: &Request) -> Option<String> {
    let h = req.headers.get("authorization")?;
    let (scheme, rest) = h.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let raw = akio_crypto::base64::STANDARD.decode(rest.trim()).ok()?;
    let s = String::from_utf8(raw).ok()?;
    let (u, _) = s.split_once(':')?;
    Some(u.to_owned())
}

impl Inner {
    /// The most a `PUT` body gathered in memory may hold: `max_put_bytes`, or
    /// [`MEMORY_PUT_BYTES`]. Such a body is held whole before the file is written (a file
    /// system without a writer, a working resource, a server without a pool), and the first
    /// two before the request is checked.
    pub(crate) fn memory_put_limit(&self) -> u64 {
        self.max_put.unwrap_or(MEMORY_PUT_BYTES)
    }

    fn new(fs: Arc<dyn FileSystem>) -> Inner {
        Inner {
            fs,
            prefix: String::new(),
            locks: Locks::mem(Arc::new(MemLocks::default())),
            props: Arc::default(),
            acls: AclStore::default(),
            versions: Arc::default(),
            state: None,
            regions: Arc::default(),
            pool: None,
            read_only: false,
            hide: None,
            browse: true,
            max_xml: None,
            max_responses: DEFAULT_MAX_RESPONSES,
            extensions: true,
            principal: None,
            on_put: None,
            on_refused: None,
            mime: Arc::new(MimeTypes::builtin()),
            default_timeout: Duration::from_secs(3600),
            max_timeout: Duration::from_secs(86400),
            infinite_depth: true,
            auth: None,
            realm: "WebDAV".to_owned(),
            principals: "/principals/".to_owned(),
            auto_version: true,
            max_put: None,
            max_ranges: 16,
            search_content_max: 16 << 20,
            max_auth_failures: DEFAULT_MAX_AUTH_FAILURES,
            auth_failures: Mutex::new(AuthLimiter::default()),
        }
    }

    /// The same configuration with fresh state.
    fn fresh(o: &Inner) -> Inner {
        let mut i = Inner::new(o.fs.clone());
        i.prefix.clone_from(&o.prefix);
        i.mime = o.mime.clone();
        i.default_timeout = o.default_timeout;
        i.max_timeout = o.max_timeout;
        i.infinite_depth = o.infinite_depth;
        i.auth.clone_from(&o.auth);
        i.realm.clone_from(&o.realm);
        i.principals.clone_from(&o.principals);
        i.auto_version = o.auto_version;
        i.max_put = o.max_put;
        i.acls.default.clone_from(&o.acls.default);
        i.acls.directory.clone_from(&o.acls.directory);
        i.pool.clone_from(&o.pool);
        i.read_only = o.read_only;
        i.hide.clone_from(&o.hide);
        i.browse = o.browse;
        i.max_xml = o.max_xml;
        i.max_responses = o.max_responses;
        i.extensions = o.extensions;
        i.principal.clone_from(&o.principal);
        i.on_put.clone_from(&o.on_put);
        i.on_refused.clone_from(&o.on_refused);
        i.max_auth_failures = o.max_auth_failures;
        i
    }
}

impl WebDav {
    /// Serves `fs` at the root of the URL space.
    pub fn new(fs: impl FileSystem) -> WebDav {
        WebDav {
            inner: Arc::new(Inner::new(Arc::new(fs))),
        }
    }

    fn with(mut self, f: impl FnOnce(&mut Inner)) -> WebDav {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            f(inner);
        } else {
            // Configured after cloning: this value gets the settings and fresh state.
            let mut inner = Inner::fresh(&self.inner);
            f(&mut inner);
            self.inner = Arc::new(inner);
        }
        self
    }

    /// The URL path the tree is mounted at (`/dav`), as sent (percent-encoded). Requests
    /// outside it answer 404, and `Destination` headers outside it 502.
    #[must_use]
    pub fn prefix(self, prefix: &str) -> WebDav {
        let p = normalize_prefix(prefix);
        self.with(|i| i.prefix = p)
    }

    /// The timeout of a lock asked for without one (default an hour) and the longest granted
    /// (default a day; `Infinite` gets this).
    #[must_use]
    pub fn lock_timeouts(self, default: Duration, max: Duration) -> WebDav {
        self.with(|i| {
            i.default_timeout = default;
            i.max_timeout = max;
        })
    }

    /// Whether `PROPFIND` with `Depth: infinity` is answered (the default) or refused with 403
    /// and `DAV:propfind-finite-depth`.
    #[must_use]
    pub fn allow_infinite_depth(self, on: bool) -> WebDav {
        self.with(|i| i.infinite_depth = on)
    }

    /// The table of content types by extension (default [`MimeTypes::builtin`]); others are
    /// `application/octet-stream`.
    #[must_use]
    pub fn mime_types(self, table: Arc<MimeTypes>) -> WebDav {
        self.with(|i| i.mime = table)
    }

    /// Names the user of each request: `Ok(None)` for a request without credentials,
    /// `Ok(Some(name))` for valid ones, `Err(())` for wrong ones (answered 401). A request
    /// the ACLs refuse to an unauthenticated user is answered 401 too, with
    /// `WWW-Authenticate: Basic realm=...`.
    #[must_use]
    pub fn authenticate(
        self,
        f: impl Fn(&Request) -> Result<Option<String>, ()> + Send + Sync + 'static,
    ) -> WebDav {
        self.with(|i| i.auth = Some(Arc::new(f)))
    }

    /// HTTP Basic authentication (RFC 7617) in `realm`: `check(user, password)` says whether
    /// the pair is valid. Use it over TLS.
    #[must_use]
    pub fn basic_auth(
        self,
        realm: &str,
        check: impl Fn(&str, &str) -> bool + Send + Sync + 'static,
    ) -> WebDav {
        let realm = realm.replace('"', "'");
        self.with(|i| {
            i.realm = realm;
            i.auth = Some(Arc::new(move |req: &Request| {
                let Some(h) = req.headers.get("authorization") else {
                    return Ok(None);
                };
                let (scheme, rest) = h.trim().split_once(' ').ok_or(())?;
                if !scheme.eq_ignore_ascii_case("basic") {
                    return Err(());
                }
                let raw = akio_crypto::base64::STANDARD
                    .decode(rest.trim())
                    .map_err(drop)?;
                let s = String::from_utf8(raw).map_err(drop)?;
                let (u, p) = s.split_once(':').ok_or(())?;
                if check(u, p) {
                    Ok(Some(u.to_owned()))
                } else {
                    Err(())
                }
            }));
        })
    }

    /// The users and groups served as principal resources, and whose groups ACLs may name
    /// ([`Principal::Group`](crate::Principal::Group)).
    #[must_use]
    pub fn directory(self, dir: acl::Directory) -> WebDav {
        self.with(|i| i.acls.directory = dir)
    }

    /// The URL path under which users' principal URLs are named in ACLs (`<prefix><user>`,
    /// default `/principals/`).
    #[must_use]
    pub fn principals(self, prefix: &str) -> WebDav {
        let p = format!("/{}/", prefix.trim_matches('/')).replace("//", "/");
        self.with(|i| i.principals = p)
    }

    /// The ACL in force where no resource up to the root has one (default: everything granted
    /// to everyone).
    #[must_use]
    pub fn default_acl(self, aces: Vec<Ace>) -> WebDav {
        self.with(|i| i.acls.default = aces)
    }

    /// Whether a `PUT` to a checked-in version-controlled file makes a new version (the
    /// default) or is refused with 409 (`DAV:cannot-modify-version-controlled-content`).
    #[must_use]
    pub fn auto_version(self, on: bool) -> WebDav {
        self.with(|i| i.auto_version = on)
    }

    /// The largest `PUT` body accepted (default: no bound beyond the file system's space for
    /// a body streamed to a [`FileWriter`](crate::FileWriter); 64 MiB for one gathered in
    /// memory: a file system without a writer, a working resource, a server
    /// without a pool); one larger is answered 413 and leaves the file as it was.
    #[must_use]
    pub fn max_put_bytes(self, n: u64) -> WebDav {
        self.with(|i| i.max_put = Some(n))
    }

    /// Keeps locks, dead properties, ACLs, owners and version histories in `dir` (made if
    /// missing): read from it now, written after each request that changes them. Version
    /// contents go under `dir/versions`. Entries for resources gone meanwhile are dropped.
    pub fn persist(self, dir: impl AsRef<Path>) -> io::Result<WebDav> {
        let dir = dir.as_ref();
        let state = StateFile::new(dir)?;
        let versions = VersionStore::on_disk(dir.join("versions"))?;
        let dav = self.with(|i| {
            i.versions = Arc::new(versions);
        });
        {
            let i = &dav.inner;
            state.load(&i.parts(), |p| i.fs.metadata(p).is_ok())?;
        }
        Ok(dav.with(|i| i.state = Some(Arc::new(state))))
    }

    /// Runs every request's file system work on `pool` rather than the engine's logical
    /// pool: a request the pool has no room for, or has not taken up within `wait`, is
    /// answered 503 with `Retry-After` ([`on_refused`](WebDav::on_refused) is told). Once
    /// taken up, work runs as long as the file system takes. A `PUT`'s later writes resume on
    /// the same pool.
    #[must_use]
    pub fn pool(self, pool: Arc<akio_pool::Pool>, wait: Duration) -> WebDav {
        self.with(|i| i.pool = Some(Given { pool, wait }))
    }

    /// Called each time a request is answered 503 because the [`pool`](WebDav::pool) had no
    /// room or did not take it up in time. It must not block.
    #[must_use]
    pub fn on_refused(self, f: impl Fn() + Send + Sync + 'static) -> WebDav {
        self.with(|i| i.on_refused = Some(Arc::new(f)))
    }

    /// Serves the tree without changing it: `OPTIONS`, `GET`, `HEAD` and `PROPFIND` are
    /// answered, every other method (`LOCK` and `UNLOCK` too) 405. `OPTIONS` then reports
    /// class 1 alone in its `DAV` header, with which macOS and Windows mount the tree
    /// read-only.
    #[must_use]
    pub fn read_only(self, on: bool) -> WebDav {
        self.with(|i| i.read_only = on)
    }

    /// Hides members by name (`f` is given one path segment, `.git`): a request whose path
    /// has a hidden segment is answered 404, a `COPY` or `MOVE` to one 403, and `PROPFIND`,
    /// `SEARCH` and listings leave hidden members out. A `DELETE`, `COPY` or `MOVE` of their
    /// collection takes them along.
    #[must_use]
    pub fn hide(self, f: impl Fn(&str) -> bool + Send + Sync + 'static) -> WebDav {
        self.with(|i| i.hide = Some(Arc::new(f)))
    }

    /// Whether `GET` of a collection is answered with an HTML list of its members (the
    /// default) or 403, as nginx's `autoindex off`. `PROPFIND` is not affected.
    #[must_use]
    pub fn listing(self, on: bool) -> WebDav {
        self.with(|i| i.browse = on)
    }

    /// The largest request body of methods other than `PUT` (the XML of `PROPFIND`,
    /// `PROPPATCH`, `LOCK` and the rest): a larger one is answered 413 (default: no bound but
    /// the server's).
    #[must_use]
    pub fn max_xml_bytes(self, n: u64) -> WebDav {
        self.with(|i| i.max_xml = Some(n))
    }

    /// The most resources one `PROPFIND` answers for: past it, the multistatus ends with a
    /// response of 507 for the request's URL (default: 10,000).
    #[must_use]
    pub fn max_propfind_responses(self, n: usize) -> WebDav {
        self.with(|i| i.max_responses = n)
    }

    /// Failed authentication attempts per source address or Basic username within a 60-second
    /// window before further checks are locked out with `429 Too Many Requests` and doubling
    /// backoff (1 s up to 60 s). `0` disables the lockout (default: 5).
    #[must_use]
    pub fn max_auth_failures(self, n: usize) -> WebDav {
        self.with(|i| i.max_auth_failures = n)
    }

    /// Whether the methods and resources beyond RFC 4918 are served (the default): access
    /// control, versioning (and `<prefix>/.webdav/`), `SEARCH`, principals. Off, the server
    /// is RFC 4918's classes 1 and 2 alone: other methods answer 405 and `OPTIONS` reports
    /// `DAV: 1, 2`.
    #[must_use]
    pub fn extensions(self, on: bool) -> WebDav {
        self.with(|i| i.extensions = on)
    }

    /// Names who sends each request, as the authentication in front of the server knows
    /// them (a middleware's), `None` for anonymous; read on the I/O thread when the request
    /// comes, so it must not block. It is the request's user where no
    /// [`authenticate`](WebDav::authenticate) is set. A lock records the user who took it,
    /// and its token then counts as submitted only in that user's requests (RFC 4918 section
    /// 6.4): from anyone else a change to the locked resource answers 423, and an `UNLOCK` or
    /// a refresh of the lock 403.
    #[must_use]
    pub fn principal(
        self,
        f: impl Fn(&Context) -> Option<String> + Send + Sync + 'static,
    ) -> WebDav {
        self.with(|i| i.principal = Some(Arc::new(f)))
    }

    /// Called once for each `PUT` that got as far as writing, when it ends: with its path,
    /// the bytes of the body it took, and the error it ended with (the file system's, or one
    /// saying the body failed or passed [`max_put_bytes`](WebDav::max_put_bytes)), `None`
    /// when it replaced the file. Called where the work runs; it must not block.
    #[must_use]
    pub fn on_put(
        self,
        f: impl Fn(&DavPath, u64, Option<&io::Error>) + Send + Sync + 'static,
    ) -> WebDav {
        self.with(|i| i.on_put = Some(Arc::new(f)))
    }

    /// Keeps the locks in `locks` rather than in a [`MemLocks`] of the server's own: one
    /// shared by servers on the same tree, as a store several machines reach. A `LOCK` it
    /// refuses as [`LockError::TooManyLocks`] or [`LockError::Unavailable`] is answered 503
    /// with `Retry-After`, a change it cannot check too; `GET` and `PROPFIND` are served,
    /// showing no locks. With [`persist`](WebDav::persist), only a `MemLocks` given here has
    /// its locks saved.
    #[must_use]
    pub fn lock_system(self, locks: Arc<dyn LockSystem>) -> WebDav {
        self.with(|i| i.locks = Locks::of(locks))
    }

    /// [`lock_system`](WebDav::lock_system) with a [`MemLocks`], which
    /// [`persist`](WebDav::persist) saves, and which can be listed and bounded.
    #[must_use]
    pub fn mem_locks(self, locks: Arc<MemLocks>) -> WebDav {
        self.with(|i| i.locks = Locks::mem(locks))
    }

    /// What this server keeps beyond the files: locks, dead properties, ACLs and owners,
    /// versions, the saved state and the holds that order requests on one part of the tree.
    /// Give it to another server on the same file system with
    /// [`with_state`](WebDav::with_state), as one built for a new configuration, so that
    /// both serve one tree as one.
    pub fn state(&self) -> DavState {
        let i = &self.inner;
        DavState {
            locks: i.locks.clone(),
            props: i.props.clone(),
            acls: i.acls.entries.clone(),
            versions: i.versions.clone(),
            file: i.state.clone(),
            regions: i.regions.clone(),
        }
    }

    /// Serves with `state` (another server's [`state`](WebDav::state)) in place of its own:
    /// set it last, as configuring a server after it replaces its state.
    #[must_use]
    pub fn with_state(self, state: DavState) -> WebDav {
        self.with(|i| {
            i.locks = state.locks;
            i.props = state.props;
            i.acls.entries = state.acls;
            i.versions = state.versions;
            i.state = state.file;
            i.regions = state.regions;
        })
    }

    /// The server's locks when they are a [`MemLocks`] (its own, or one given with
    /// [`mem_locks`](WebDav::mem_locks)).
    pub fn mem_locks_of(&self) -> Option<Arc<MemLocks>> {
        self.inner.locks.mem.clone()
    }

    /// Sets the ACL of the resource at `path` (a decoded path under the tree, `/a/b`).
    pub fn set_acl(&self, path: &str, aces: Vec<Ace>) -> Result<(), PathError> {
        let p = DavPath::parse(path, "")?;
        self.inner.acls.set(&p, aces);
        self.inner.save();
        Ok(())
    }

    /// Answers `req` on the calling thread (which the file system may block). The body is
    /// `req.body`, whole.
    pub fn handle(&self, req: &Request) -> Response {
        self.inner.handle(req, None, None)
    }
}

/// A server's state beyond the files ([`WebDav::state`]), to share with another server on the
/// same file system ([`WebDav::with_state`]).
#[derive(Clone)]
pub struct DavState {
    locks: Locks,
    props: Arc<PropStore>,
    acls: Arc<acl::AclEntries>,
    versions: Arc<VersionStore>,
    file: Option<Arc<StateFile>>,
    regions: Arc<Regions>,
}

impl std::fmt::Debug for DavState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DavState")
            .field("persisted", &self.file.is_some())
            .finish_non_exhaustive()
    }
}

impl Service for WebDav {
    fn call(&self, ctx: &mut Context) {
        let inner = self.inner.clone();
        if let Some(r) = inner.refused_early(ctx.req()) {
            ctx.respond(r);
            return;
        }
        let peer = Some(ctx.peer().ip().to_canonical());
        let mut user = inner.principal.as_ref().and_then(|f| f(ctx));
        // A `PUT` with no body (`Content-Length: 0`, an empty file from rclone or Finder) is
        // dispatched whole even though it asks for a stream: its sink would never hear `End`.
        if *ctx.method() == Method::Put && ctx.body_streams() {
            crate::upload::start(inner, ctx, user, peer);
            return;
        }
        if ctx.body_streams() {
            // A body of another method, streamed only so that `max_xml_bytes` bounds it while
            // it comes: gathered, then dispatched whole.
            if let Some(max) = inner.max_xml {
                if !ctx.limit_body(max) {
                    return;
                }
            }
            let mut req = Some(ctx.req().clone());
            let mut buf = Vec::new();
            ctx.on_body(move |ctx, ev| match ev {
                BodyEvent::Chunk(c) => buf.extend_from_slice(c),
                BodyEvent::End(_) => {
                    if let Some(mut r) = req.take() {
                        r.body = std::mem::take(&mut buf);
                        dispatch(inner.clone(), ctx, Some(r), user.take(), peer);
                    }
                }
                BodyEvent::TooLarge => {}
            });
            return;
        }
        dispatch(inner, ctx, None, user, peer);
    }

    fn body_mode(&self, req: &Request) -> BodyMode {
        if req.method == Method::Put || self.inner.max_xml.is_some() {
            BodyMode::Stream
        } else {
            BodyMode::Buffered
        }
    }
}

/// Answers a request on the pool its work runs on (`req`: the request with its body gathered,
/// when it streamed).
pub(crate) fn dispatch(
    inner: Arc<Inner>,
    ctx: &mut Context,
    req: Option<Request>,
    user: Option<String>,
    peer: Option<IpAddr>,
) {
    let given = inner.pool.clone();
    let refused = inner.on_refused.clone();
    let runner = match (&given, ctx.executor()) {
        (Some(g), _) => Runner::Pool(g.pool.clone()),
        (None, Some(e)) => Runner::Exec(e),
        (None, None) => Runner::Here,
    };
    let run = move |d: Detached| {
        let r = req.as_ref().unwrap_or_else(|| d.req());
        match inner.answer(r, user, peer) {
            Answer::Whole(resp) => d.respond(resp),
            Answer::List(list) => crate::listing::stream(inner, list, d, runner),
        }
    };
    if let Some(given) = given {
        let Some(d) = ctx.detach() else { return };
        crate::run::on_pool(&given, d, refused, run);
    } else if ctx.executor().is_some() {
        let _queued = ctx.detach_to_pool(run);
    } else if let Some(d) = ctx.detach() {
        run(d);
    }
}

// ---------------------------------------------------------------------------------------------
// Responses and helpers
// ---------------------------------------------------------------------------------------------

macro_rules! tri {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
}

/// A request refused, with its answer (boxed: a `Response` is large for an `Err`).
pub(crate) type Refusal = Box<Response>;

pub(crate) fn refuse(code: u16) -> Refusal {
    Box::new(status(code))
}

/// Safe-serving headers for uploaded file and version content so active document types
/// (HTML, SVG, XML, JS, ...) cannot render or execute inline under the WebDAV origin.
pub(crate) fn safe_download_headers(resp: &mut Response) {
    resp.headers.set("x-content-type-options", "nosniff");
    resp.headers.set("content-disposition", "attachment");
    resp.headers.set("content-security-policy", "sandbox");
}

pub(crate) fn status(code: u16) -> Response {
    Response::new(code)
}

pub(crate) fn xml_response(code: u16, body: String) -> Response {
    Response::with_body(code, "application/xml; charset=utf-8", body.into_bytes())
}

pub(crate) fn xml_head() -> String {
    "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n".to_owned()
}

/// A `DAV:error` body holding `inner` (precondition elements).
pub(crate) fn dav_error(code: u16, inner: &str) -> Response {
    let mut s = xml_head();
    let _ = write!(s, "<D:error xmlns:D=\"DAV:\">{inner}</D:error>");
    xml_response(code, s)
}

pub(crate) fn status_line(code: u16) -> String {
    format!("HTTP/1.1 {code} {}", reason(code))
}

pub(crate) fn io_status(e: &io::Error) -> u16 {
    match e.kind() {
        io::ErrorKind::NotFound => 404,
        io::ErrorKind::PermissionDenied => 403,
        io::ErrorKind::StorageFull => 507,
        io::ErrorKind::FileTooLarge => 413,
        io::ErrorKind::AlreadyExists => 412,
        io::ErrorKind::DirectoryNotEmpty
        | io::ErrorKind::IsADirectory
        | io::ErrorKind::NotADirectory => 409,
        _ => 500,
    }
}

pub(crate) fn multistatus(prefix: &str, failed: &[(DavPath, u16)]) -> Response {
    let mut s = xml_head();
    s.push_str("<D:multistatus xmlns:D=\"DAV:\">");
    for (p, code) in failed {
        let _ = write!(
            s,
            "<D:response><D:href>{}</D:href><D:status>{}</D:status></D:response>",
            escape(&p.href(prefix, false)),
            status_line(*code)
        );
    }
    s.push_str("</D:multistatus>");
    xml_response(207, s)
}

/// `2026-12-01T10:00:00Z`.
pub(crate) fn rfc3339(t: SystemTime) -> Option<String> {
    let secs = t.duration_since(SystemTime::UNIX_EPOCH).ok()?.as_secs();
    let days = i64::try_from(secs / 86400).ok()?;
    let rem = secs % 86400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    Some(format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    ))
}

pub(crate) fn unix_secs(t: SystemTime) -> Option<u64> {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

pub(crate) fn weak_eq(a: &str, b: &str) -> bool {
    a.trim_start_matches("W/") == b.trim_start_matches("W/")
}

fn etag_list_matches(list: &str, etag: &str, weak: bool) -> bool {
    list.split(',').map(str::trim).any(|t| {
        t == "*"
            || if weak {
                weak_eq(t, etag)
            } else {
                !t.starts_with("W/") && t == etag
            }
    })
}

/// RFC 9110's preconditions (`If-Match`, `If-Unmodified-Since`, `If-None-Match`,
/// `If-Modified-Since`) against the resource's state; `safe` for GET and HEAD.
pub(crate) fn preconditions(
    req: &Request,
    meta: Option<&Metadata>,
    safe: bool,
) -> Option<Response> {
    let etag = meta.map(Metadata::etag);
    let modified = meta.and_then(|m| m.modified).and_then(unix_secs);
    if let Some(im) = req.headers.get("if-match") {
        let ok = etag
            .as_deref()
            .is_some_and(|e| etag_list_matches(im, e, false));
        if !ok {
            return Some(status(412));
        }
    } else {
        let ius = req
            .headers
            .get("if-unmodified-since")
            .and_then(parse_http_date);
        if ius.zip(modified).is_some_and(|(ius, m)| m > ius) {
            return Some(status(412));
        }
    }
    if let Some(inm) = req.headers.get("if-none-match") {
        if etag
            .as_deref()
            .is_some_and(|e| etag_list_matches(inm, e, true))
        {
            if safe {
                let mut r = status(304);
                if let Some(e) = &etag {
                    r.headers.set("etag", e);
                }
                return Some(r);
            }
            return Some(status(412));
        }
    } else if safe {
        let ims = req
            .headers
            .get("if-modified-since")
            .and_then(parse_http_date);
        if ims.zip(modified).is_some_and(|(ims, m)| m <= ims) {
            return Some(status(304));
        }
    }
    None
}

/// The `bytes=` ranges of a `len`-byte body, sorted and with overlapping or adjacent ones
/// merged, as (offset, length): `Ok(None)` for no range header this server applies (another
/// unit, a malformed one, more than `max` ranges), `Err` when none can be satisfied.
fn byte_ranges(h: &str, len: u64, max: usize) -> Result<Option<Vec<(u64, u64)>>, ()> {
    let Some(spec) = h.trim().strip_prefix("bytes=") else {
        return Ok(None);
    };
    let mut out: Vec<(u64, u64)> = Vec::new();
    let parts: Vec<&str> = spec
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() || parts.len() > max {
        return Ok(None);
    }
    for part in parts {
        let Some((a, b)) = part.split_once('-') else {
            return Ok(None);
        };
        let (a, b) = (a.trim(), b.trim());
        let (start, end) = if a.is_empty() {
            let Ok(n) = b.parse::<u64>() else {
                return Ok(None);
            };
            if n == 0 {
                continue;
            }
            (len.saturating_sub(n), len.saturating_sub(1))
        } else {
            let Ok(s) = a.parse::<u64>() else {
                return Ok(None);
            };
            let e = if b.is_empty() {
                len.saturating_sub(1)
            } else {
                let Ok(e) = b.parse::<u64>() else {
                    return Ok(None);
                };
                if e < s {
                    return Ok(None);
                }
                e.min(len.saturating_sub(1))
            };
            (s, e)
        };
        if len == 0 || start >= len {
            continue;
        }
        out.push((start, end));
    }
    if out.is_empty() {
        return Err(());
    }
    out.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (s, e) in out {
        match merged.last_mut() {
            Some(last) if s <= last.1.saturating_add(1) => last.1 = last.1.max(e),
            _ => merged.push((s, e)),
        }
    }
    Ok(Some(
        merged.into_iter().map(|(s, e)| (s, e - s + 1)).collect(),
    ))
}

pub(crate) fn read_span(content: &mut Content, off: u64, n: u64) -> io::Result<Vec<u8>> {
    match content {
        Content::Bytes(b) => Ok(b[off as usize..(off + n) as usize].to_vec()),
        Content::File { file, .. } => {
            use std::io::{Read, Seek, SeekFrom};
            file.seek(SeekFrom::Start(off))?;
            let mut v = vec![0; usize::try_from(n).map_err(io::Error::other)?];
            file.read_exact(&mut v)?;
            Ok(v)
        }
    }
}

pub(crate) fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    if akio_crypto::rand::fill_random(&mut b).is_err() {
        let t = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        return format!("{t:032x}");
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------------------------------------
// One request
// ---------------------------------------------------------------------------------------------

/// A request once its target, user and version are known.
pub(crate) struct Call<'a> {
    pub(crate) req: &'a Request,
    pub(crate) path: DavPath,
    pub(crate) user: Option<String>,
    /// `?version=N`: the request is for that version of the resource.
    pub(crate) version: Option<u32>,
    /// The lock tokens the `If` header submitted, those of the request's user's locks.
    pub(crate) tokens: Vec<String>,
    /// The `If` header named a lock of another user's, whose token does not count.
    pub(crate) foreign: bool,
    /// The `Label` header: the version of a version-controlled resource it selects.
    pub(crate) label: Option<String>,
}

pub(crate) enum Depth {
    Zero,
    One,
    Infinity,
}

#[derive(Clone)]
pub(crate) enum Find {
    AllProp,
    PropName,
    Prop(Vec<Name>),
}

/// A live property's value for one resource.
pub(crate) enum Live {
    /// Its content, as XML.
    Value(String),
    /// The requester may not read it.
    Forbidden,
    /// Not defined on this resource.
    Absent,
}

fn mutating(method: &str) -> bool {
    matches!(
        method,
        "PUT"
            | "DELETE"
            | "MKCOL"
            | "COPY"
            | "MOVE"
            | "PROPPATCH"
            | "LOCK"
            | "UNLOCK"
            | "ACL"
            | "VERSION-CONTROL"
            | "CHECKOUT"
            | "CHECKIN"
            | "UNCHECKOUT"
            | "UPDATE"
            | "LABEL"
            | "MERGE"
            | "MKWORKSPACE"
            | "MKACTIVITY"
            | "BASELINE-CONTROL"
    )
}

impl Inner {
    pub(crate) fn parts(&self) -> Parts<'_> {
        Parts {
            props: &self.props,
            locks: self.locks.mem.as_deref(),
            acls: &self.acls,
            versions: &self.versions,
        }
    }

    /// Writes the state when it is persisted. A failed write is not the request's failure:
    /// the next change writes the whole state again.
    pub(crate) fn save(&self) {
        if let Some(s) = &self.state {
            let _ = s.save(&self.parts());
        }
    }

    /// The methods [`read_only`](WebDav::read_only) serves.
    const READ_ONLY_ALLOW: &'static str = "OPTIONS, GET, HEAD, PROPFIND";
    /// The methods of RFC 4918, those served without [`extensions`](WebDav::extensions).
    const RFC4918_ALLOW: &'static str =
        "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, COPY, MOVE, PROPFIND, PROPPATCH, LOCK, UNLOCK";

    /// A request refused by its method alone, before anything is looked up.
    pub(crate) fn refused_early(&self, req: &Request) -> Option<Response> {
        let m = req.method.as_str();
        if self.read_only && !matches!(m, "OPTIONS" | "GET" | "HEAD" | "PROPFIND") {
            return Some(status(405).header("allow", Self::READ_ONLY_ALLOW));
        }
        if !self.extensions
            && !matches!(
                m,
                "OPTIONS"
                    | "GET"
                    | "HEAD"
                    | "PUT"
                    | "DELETE"
                    | "MKCOL"
                    | "COPY"
                    | "MOVE"
                    | "PROPFIND"
                    | "PROPPATCH"
                    | "LOCK"
                    | "UNLOCK"
            )
        {
            return Some(status(405).header("allow", Self::RFC4918_ALLOW));
        }
        None
    }

    /// `OPTIONS`' headers, as the server is configured.
    pub(crate) fn options_here(&self) -> Response {
        if self.read_only {
            return status(200)
                .header("dav", "1")
                .header("allow", Self::READ_ONLY_ALLOW)
                .header("ms-author-via", "DAV");
        }
        if !self.extensions {
            return status(200)
                .header("dav", "1, 2")
                .header("allow", Self::RFC4918_ALLOW)
                .header("ms-author-via", "DAV");
        }
        options()
    }

    /// Whether `path` has a segment [`hide`](WebDav::hide) hides.
    pub(crate) fn hidden(&self, path: &DavPath) -> bool {
        self.hide
            .as_ref()
            .is_some_and(|h| path.segments().any(|s| h(s)))
    }

    /// The members of the collection at `path`, but those hidden.
    pub(crate) fn members(&self, path: &DavPath) -> io::Result<Vec<String>> {
        let mut names = self.fs.read_dir(path)?;
        if let Some(h) = &self.hide {
            names.retain(|n| !h(n));
        }
        Ok(names)
    }

    /// Answers `req` whole, on the calling thread.
    pub(crate) fn handle(
        &self,
        req: &Request,
        user: Option<String>,
        peer: Option<IpAddr>,
    ) -> Response {
        match self.answer(req, user, peer) {
            Answer::Whole(r) => r,
            Answer::List(mut list) => {
                let mut s = String::new();
                self.list_more(&mut list, &mut s, usize::MAX);
                xml_response(207, s)
            }
        }
    }

    /// Answers `req`: whole, or a large multistatus to write a piece at a time.
    pub(crate) fn answer(
        &self,
        req: &Request,
        user: Option<String>,
        peer: Option<IpAddr>,
    ) -> Answer {
        if let Some(r) = self.refused_early(req) {
            return r.into();
        }
        if req.method.as_str() == "OPTIONS" && req.path() == "*" {
            return self.options_here().into();
        }
        if self.extensions {
            if let Some(r) = self.principal_request(req, peer) {
                return r.into();
            }
        }
        let mut call = match self.begin(req, user, peer) {
            Ok(c) => c,
            Err(r) => return (*r).into(),
        };
        let regions = self.regions_for(&call);
        let held = self.regions.take(regions);
        let answer = self.dispatch(&mut call);
        drop(held);
        if let Answer::Whole(resp) = &answer {
            if mutating(req.method.as_str()) && resp.status < 400 {
                self.save();
            }
        }
        answer
    }

    /// The target, the user and the version of `req`.
    pub(crate) fn begin<'a>(
        &self,
        req: &'a Request,
        principal: Option<String>,
        peer: Option<IpAddr>,
    ) -> Result<Call<'a>, Refusal> {
        let path = match DavPath::parse(req.path(), &self.prefix) {
            Ok(p) => p,
            Err(PathError::OutsidePrefix) => return Err(Box::new(status(404))),
            Err(PathError::Traversal) => return Err(Box::new(status(403))),
            Err(_) => return Err(Box::new(status(400))),
        };
        if self.hidden(&path) || (!self.extensions && crate::res::is_meta(&path)) {
            return Err(Box::new(status(404)));
        }
        let user = match self.auth {
            Some(_) => self.user_of(req, peer)?,
            None => principal,
        };
        let version = match req.query_param("version") {
            Some(v) if self.extensions => Some(v.parse::<u32>().map_err(|_| status(400))?),
            _ => None,
        };
        let label = req.headers.get("label").map(|l| l.trim().to_owned());
        Ok(Call {
            req,
            path,
            user,
            version,
            tokens: Vec::new(),
            foreign: false,
            label,
        })
    }

    /// The user of `req` (401 for wrong credentials, 429 during auth-failure backoff).
    pub(crate) fn user_of(
        &self,
        req: &Request,
        peer: Option<IpAddr>,
    ) -> Result<Option<String>, Refusal> {
        let Some(a) = &self.auth else {
            return Ok(None);
        };
        let basic_user = basic_username(req);
        let now = Instant::now();
        if self.max_auth_failures > 0 {
            let wait = self
                .auth_failures
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .retry_after(now, peer, basic_user.as_deref());
            if let Some(d) = wait {
                let secs = d.as_secs().max(1);
                return Err(Box::new(
                    Response::text(429, "Too Many Requests")
                        .header("retry-after", secs.to_string()),
                ));
            }
        }
        match a(req) {
            Ok(Some(u)) => {
                if self.max_auth_failures > 0 {
                    self.auth_failures
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .note_success(peer, &u);
                }
                Ok(Some(u))
            }
            Ok(None) => Ok(None),
            Err(()) => {
                if self.max_auth_failures > 0 {
                    self.auth_failures
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .note_failure(now, peer, basic_user.as_deref(), self.max_auth_failures);
                }
                Err(Box::new(self.unauthorized()))
            }
        }
    }

    pub(crate) fn unauthorized(&self) -> Response {
        status(401).header(
            "www-authenticate",
            format!("Basic realm=\"{}\", charset=\"UTF-8\"", self.realm),
        )
    }

    /// What `call` reads and changes, for [`Regions::take`].
    pub(crate) fn regions_for(&self, call: &Call<'_>) -> Vec<Region> {
        let p = &call.path;
        let parent = || Region::read(&p.parent().unwrap_or_else(DavPath::root));
        let deep_header = || {
            call.req
                .headers
                .get("depth")
                .is_none_or(|d| d.trim().eq_ignore_ascii_case("infinity"))
        };
        let dest = || {
            call.req
                .headers
                .get("destination")
                .and_then(|d| self.uri_to_path(call.req, d).ok())
        };
        let method = call.req.method.as_str();
        if crate::res::is_meta(p) || call.version.is_some() {
            let meta_root = DavPath::root()
                .join(crate::res::META)
                .unwrap_or_else(DavPath::root);
            return match method {
                "OPTIONS" | "GET" | "HEAD" | "PROPFIND" | "REPORT" => {
                    vec![Region::read(p), Region::read(&meta_root)]
                }
                _ => vec![Region::write_tree(&meta_root)],
            };
        }
        match method {
            "GET" | "HEAD" | "REPORT" | "UNLOCK" => vec![Region::read(p)],
            "PROPFIND" => match call.req.headers.get("depth").map(str::trim) {
                Some("0") => vec![Region::read(p)],
                _ => vec![Region::read_tree(p)],
            },
            "SEARCH" => {
                // The scopes the query names, read deeply; the whole tree when they cannot
                // be told.
                let scopes = xml::parse(&call.req.body)
                    .ok()
                    .and_then(|r| search::parse(&r))
                    .map(|q| {
                        q.scopes
                            .iter()
                            .map(|sc| self.scope_path(call, &sc.href))
                            .collect::<Option<Vec<_>>>()
                    });
                match scopes {
                    Some(Some(v)) if !v.is_empty() => v.iter().map(Region::read_tree).collect(),
                    _ => vec![Region::read_tree(&DavPath::root())],
                }
            }
            "PUT" | "MKCOL" => vec![Region::write(p), parent()],
            "DELETE" => vec![Region::write_tree(p), parent()],
            "PROPPATCH" | "ACL" | "CHECKOUT" | "CHECKIN" | "LABEL" => vec![Region::write(p)],
            "UNCHECKOUT" => vec![Region::write_tree(p)],
            "VERSION-CONTROL" | "MKWORKSPACE" => vec![Region::write_tree(p), parent()],
            "UPDATE" | "MERGE" | "BASELINE-CONTROL" => vec![Region::write_tree(p)],
            "LOCK" => {
                if deep_header() {
                    vec![Region::write_tree(p), parent()]
                } else {
                    vec![Region::write(p), parent()]
                }
            }
            "COPY" | "MOVE" => {
                let mut v = vec![
                    if call.req.method.as_str() == "MOVE" {
                        Region::write_tree(p)
                    } else {
                        Region::read_tree(p)
                    },
                    parent(),
                ];
                if let Some(d) = dest() {
                    v.push(Region::read(&d.parent().unwrap_or_else(DavPath::root)));
                    v.push(Region::write_tree(&d));
                }
                v
            }
            _ => Vec::new(),
        }
    }

    pub(crate) fn dispatch(&self, call: &mut Call<'_>) -> Answer {
        if let Some(h) = call.req.headers.get("if") {
            (call.tokens, call.foreign) =
                match self.eval_if(call.req, h, &call.path, call.user.as_deref()) {
                    Ok(t) => t,
                    Err(503) => return busy().into(),
                    Err(c) => return status(c).into(),
                };
        }
        let method = call.req.method.as_str();
        // A `Label` on a read of a version-controlled resource reads the labelled version.
        if let (Some(l), "GET" | "HEAD" | "PROPFIND") = (&call.label, method) {
            if let Some((_, h)) = self.versions.of(&call.path) {
                match h.by_label(l) {
                    Some(n) => call.version = Some(n),
                    None => return dav_error(409, "<D:must-select-version-in-history/>").into(),
                }
            }
        }
        let call = &*call;
        if call.version.is_some() || crate::res::is_meta(&call.path) {
            return self.meta_dispatch(call).into();
        }
        let resp = match method {
            "OPTIONS" if !self.extensions || self.read_only => self.options_here(),
            "OPTIONS" => self.options_for(call),
            "GET" | "HEAD" => self.get(call),
            "PUT" => self.put(call),
            "DELETE" => self.delete(call),
            "MKCOL" => self.mkcol(call),
            "COPY" => self.copy_move(call, false),
            "MOVE" => self.copy_move(call, true),
            "PROPFIND" => return self.propfind(call),
            "PROPPATCH" => self.proppatch(call),
            "LOCK" => self.lock(call),
            "UNLOCK" => self.unlock(call),
            "ACL" => self.acl(call),
            "SEARCH" => self.search(call),
            "REPORT" => self.report(call),
            "VERSION-CONTROL" => self.version_control(call),
            "CHECKOUT" => self.checkout(call),
            "CHECKIN" => self.checkin(call),
            "UNCHECKOUT" => self.uncheckout(call),
            "UPDATE" => self.update(call),
            "LABEL" => self.label(call),
            "MERGE" => self.merge(call),
            "MKWORKSPACE" => self.mkworkspace(call),
            "BASELINE-CONTROL" => self.baseline_control(call),
            "MKACTIVITY" => status(403),
            _ => status(405).header("allow", ALLOW),
        };
        resp.into()
    }

    pub(crate) fn meta(&self, path: &DavPath) -> Result<Option<Metadata>, u16> {
        match self.fs.metadata(path) {
            Ok(m) => Ok(Some(m)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_status(&e)),
        }
    }

    /// The answer to a lock system's refusal: 423 for a lock in the way, 503 with
    /// `Retry-After` for one it cannot check or take now.
    pub(crate) fn locked(&self, e: &LockError) -> Response {
        match e {
            LockError::Locked(root) => {
                let collection = self.fs.metadata(root).is_ok_and(|m| m.is_dir);
                dav_error(
                    423,
                    &format!(
                        "<D:lock-token-submitted><D:href>{}</D:href></D:lock-token-submitted>",
                        escape(&root.href(&self.prefix, collection))
                    ),
                )
            }
            LockError::Conflict(other) => {
                let collection = self.fs.metadata(&other.root).is_ok_and(|m| m.is_dir);
                dav_error(
                    423,
                    &format!(
                        "<D:no-conflicting-lock><D:href>{}</D:href></D:no-conflicting-lock>",
                        escape(&self.href(&other.root, collection))
                    ),
                )
            }
            LockError::TooManyLocks | LockError::Unavailable(_) => busy(),
        }
    }

    /// The parent of `path` must be an existing collection (409 otherwise).
    pub(crate) fn parent_ok(&self, path: &DavPath) -> Result<(), u16> {
        let Some(parent) = path.parent() else {
            return Err(409);
        };
        match self.meta(&parent)? {
            Some(m) if m.is_dir => Ok(()),
            _ => Err(409),
        }
    }

    /// Whether the requester holds `privilege` on `path`: `Err` with the answer when not
    /// (401 for an unauthenticated requester when there is an authenticator, else 403 with
    /// `DAV:need-privileges`).
    pub(crate) fn need(
        &self,
        call: &Call<'_>,
        path: &DavPath,
        privilege: Privilege,
    ) -> Result<(), Refusal> {
        if self.acls.open() || self.acls.allows(path, call.user.as_deref(), privilege) {
            return Ok(());
        }
        if call.user.is_none() && self.auth.is_some() {
            return Err(Box::new(self.unauthorized()));
        }
        let collection = self.fs.metadata(path).is_ok_and(|m| m.is_dir);
        Err(Box::new(dav_error(
            403,
            &format!(
                "<D:need-privileges><D:resource><D:href>{}</D:href><D:privilege><D:{}/></D:privilege></D:resource></D:need-privileges>",
                escape(&path.href(&self.prefix, collection)),
                privilege.name()
            ),
        )))
    }

    /// [`need`](Self::need) on the parent collection of `path` (the root for the root).
    pub(crate) fn need_parent(
        &self,
        call: &Call<'_>,
        path: &DavPath,
        privilege: Privilege,
    ) -> Result<(), Refusal> {
        self.need(
            call,
            &path.parent().unwrap_or_else(DavPath::root),
            privilege,
        )
    }

    pub(crate) fn can_read(&self, call: &Call<'_>, path: &DavPath) -> bool {
        self.acls.open()
            || self
                .acls
                .allows(path, call.user.as_deref(), Privilege::Read)
    }

    pub(crate) fn set_owner(&self, call: &Call<'_>, path: &DavPath) {
        if let Some(u) = &call.user {
            self.acls.set_owner(path, u);
        }
    }

    /// [`eval_if`](Self::eval_if) with its failure answered.
    pub(crate) fn if_tokens(
        &self,
        req: &Request,
        h: &str,
        path: &DavPath,
        user: Option<&str>,
    ) -> Result<(Vec<String>, bool), Refusal> {
        self.eval_if(req, h, path, user).map_err(|c| {
            if c == 503 {
                Box::new(busy())
            } else {
                refuse(c)
            }
        })
    }

    /// Evaluates an `If` header: 400 when malformed, 412 when no list holds. Otherwise the
    /// lock tokens of the lists that hold, which the request has thereby submitted.
    ///
    /// A token counts as submitted only when its lock is `user`'s; the `bool` says the header
    /// named a lock of someone else's. 503 when the lock system cannot be reached.
    pub(crate) fn eval_if(
        &self,
        req: &Request,
        h: &str,
        path: &DavPath,
        user: Option<&str>,
    ) -> Result<(Vec<String>, bool), u16> {
        let lists = parse_if(h).ok_or(400u16)?;
        // Each token's lock, looked up once.
        let mut seen: Vec<(String, Option<Lock>)> = Vec::new();
        let mut lookup = |t: &str| -> Result<Option<Lock>, u16> {
            if let Some((_, l)) = seen.iter().find(|(k, _)| k == t) {
                return Ok(l.clone());
            }
            let l = self.locks.get(t).map_err(|_| 503u16)?;
            seen.push((t.to_owned(), l.clone()));
            Ok(l)
        };
        let mut tokens = Vec::new();
        let mut foreign = false;
        let mut any = false;
        for list in &lists {
            let target = match &list.resource {
                None => Some(path.clone()),
                Some(uri) => self.uri_to_path(req, uri).ok(),
            };
            let Some(target) = target else { continue };
            let etag = self.fs.metadata(&target).ok().map(|m| m.etag());
            let mut holds = true;
            for (not, c) in &list.conds {
                let hit = match c {
                    Cond::Token(t) => lookup(t)?.is_some_and(|l| l.covers(&target)),
                    Cond::Etag(e) => etag.as_deref().is_some_and(|x| weak_eq(x, e)),
                };
                if hit == *not {
                    holds = false;
                    break;
                }
            }
            if holds {
                any = true;
                for (not, c) in &list.conds {
                    if let (false, Cond::Token(t)) = (not, c) {
                        let theirs = lookup(t)?.is_some_and(|l| l.principal.as_deref() != user);
                        if theirs {
                            foreign = true;
                        } else if !tokens.contains(t) {
                            tokens.push(t.clone());
                        }
                    }
                }
            }
        }
        if any { Ok((tokens, foreign)) } else { Err(412) }
    }

    /// The path a `Destination` or tagged `If` URI names: 400 when it is not a URI, 502 when
    /// it is another server's or outside the prefix, 403 when it climbs above the root.
    pub(crate) fn uri_to_path(&self, req: &Request, uri: &str) -> Result<DavPath, u16> {
        let (auth, raw) = uri_path(uri.trim()).ok_or(400u16)?;
        if let (Some(a), Some(host)) = (auth, req.headers.get("host")) {
            if !a.eq_ignore_ascii_case(host) {
                return Err(502);
            }
        }
        DavPath::parse(raw, &self.prefix).map_err(|e| match e {
            PathError::OutsidePrefix => 502,
            PathError::Traversal => 403,
            _ => 400,
        })
    }

    /// The path a SEARCH scope's href names (relative to the request URI, or absolute).
    pub(crate) fn scope_path(&self, call: &Call<'_>, href: &str) -> Option<DavPath> {
        if href.starts_with('/') || href.contains("://") {
            self.uri_to_path(call.req, href).ok()
        } else {
            let mut b = self.href(&call.path, true);
            b.push_str(href);
            self.uri_to_path(call.req, &b).ok()
        }
    }

    /// RFC 5323's query schema discovery for `DAV:basicsearch`: the properties a query may
    /// use, their types, and the operators.
    fn query_schema(&self, call: &Call<'_>) -> Response {
        let mut s = xml_head();
        let _ = write!(
            s,
            "<D:multistatus xmlns:D=\"DAV:\" xmlns:xs=\"http://www.w3.org/2001/XMLSchema\"><D:response><D:href>{}</D:href><D:status>{}</D:status><D:query-schema><D:basicsearchschema><D:properties>",
            escape(&self.href(&call.path, true)),
            status_line(200)
        );
        for (p, ty, caseless) in search::SCHEMA {
            let _ = write!(
                s,
                "<D:propdesc><D:prop><D:{p}/></D:prop><D:datatype><xs:{ty}/></D:datatype><D:searchable/><D:selectable/><D:sortable/>{}</D:propdesc>",
                if *caseless { "<D:caseless/>" } else { "" }
            );
        }
        s.push_str(
            "<D:any-other-property><D:searchable/><D:selectable/><D:sortable/><D:caseless/></D:any-other-property></D:properties><D:operators>",
        );
        for (op, operands) in search::OPERATORS {
            let _ = write!(
                s,
                "<D:opdesc allow-pcdata=\"yes\"><D:{op}/>{operands}</D:opdesc>"
            );
        }
        s.push_str(
            "</D:operators></D:basicsearchschema></D:query-schema></D:response></D:multistatus>",
        );
        xml_response(207, s)
    }

    pub(crate) fn content_type(&self, path: &DavPath) -> String {
        path.name()
            .rsplit_once('.')
            .and_then(|(_, ext)| self.mime.get(&ext.to_ascii_lowercase()))
            .unwrap_or("application/octet-stream")
            .to_owned()
    }

    pub(crate) fn href(&self, path: &DavPath, collection: bool) -> String {
        path.href(&self.prefix, collection)
    }

    // --- GET, HEAD ---------------------------------------------------------------------------

    pub(crate) fn get(&self, call: &Call<'_>) -> Response {
        let path = &call.path;
        tri!(self.need(call, path, Privilege::Read));
        let meta = match self.meta(path) {
            Ok(Some(m)) => m,
            Ok(None) => return status(404),
            Err(c) => return status(c),
        };
        if meta.is_dir {
            if !self.browse {
                return status(403);
            }
            return self.listing(call);
        }
        if let Some(r) = preconditions(call.req, Some(&meta), true) {
            return r;
        }
        let content = match self.fs.read(path) {
            Ok(c) => c,
            Err(e) => return status(io_status(&e)),
        };
        let mut resp = self.send_content(call.req, content, &self.content_type(path), &meta.etag());
        if let Some(m) = meta.modified.and_then(unix_secs) {
            resp.headers.set("last-modified", format_http_date(m));
        }
        resp
    }

    /// `content` answered whole, as one range, or as `multipart/byteranges`.
    pub(crate) fn send_content(
        &self,
        req: &Request,
        mut content: Content,
        ctype: &str,
        etag: &str,
    ) -> Response {
        let len = match &content {
            Content::Bytes(b) => b.len() as u64,
            Content::File { len, .. } => *len,
        };
        let range_hdr = req.headers.get("range").filter(|_| {
            req.headers
                .get("if-range")
                .is_none_or(|ir| ir.trim() == etag)
        });
        let mut ranges = None;
        if let Some(h) = range_hdr {
            match byte_ranges(h, len, self.max_ranges) {
                Ok(r) => ranges = r,
                Err(()) => return status(416).header("content-range", format!("bytes */{len}")),
            }
        }
        let mut resp = match ranges.as_deref() {
            None => match content {
                Content::Bytes(b) => Response::with_body(200, ctype, b.to_vec()),
                Content::File { file, len } => {
                    Response::from_file(200, ctype, FileBody::new(Arc::new(file), 0, len))
                }
            },
            Some(&[(off, n)]) => {
                let mut r = match content {
                    Content::Bytes(b) => Response::with_body(
                        206,
                        ctype,
                        b[off as usize..(off + n) as usize].to_vec(),
                    ),
                    Content::File { file, .. } => {
                        Response::from_file(206, ctype, FileBody::new(Arc::new(file), off, n))
                    }
                };
                r.headers.set(
                    "content-range",
                    format!("bytes {off}-{}/{len}", off + n - 1),
                );
                r
            }
            Some(many) => {
                let total: u64 = many.iter().map(|(_, n)| n).sum();
                if total > 64 << 20 {
                    // Too much to gather: the whole body instead, from the file.
                    match content {
                        Content::Bytes(b) => Response::with_body(200, ctype, b.to_vec()),
                        Content::File { file, len } => {
                            Response::from_file(200, ctype, FileBody::new(Arc::new(file), 0, len))
                        }
                    }
                } else {
                    let boundary = random_hex(12);
                    let mut body = Vec::with_capacity(total as usize + many.len() * 96);
                    for &(off, n) in many {
                        let part = match read_span(&mut content, off, n) {
                            Ok(p) => p,
                            Err(e) => return status(io_status(&e)),
                        };
                        body.extend_from_slice(
                            format!(
                                "--{boundary}\r\nContent-Type: {ctype}\r\nContent-Range: bytes {off}-{}/{len}\r\n\r\n",
                                off + n - 1
                            )
                            .as_bytes(),
                        );
                        body.extend_from_slice(&part);
                        body.extend_from_slice(b"\r\n");
                    }
                    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
                    Response::with_body(
                        206,
                        &format!("multipart/byteranges; boundary={boundary}"),
                        body,
                    )
                }
            }
        };
        resp.headers.set("etag", etag);
        resp.headers.set("accept-ranges", "bytes");
        // The Content-Type comes from the uploaded file's name. Never let an uploaded HTML
        // or SVG document render inline under the WebDAV origin with the user's cookies.
        safe_download_headers(&mut resp);
        resp
    }

    pub(crate) fn listing(&self, call: &Call<'_>) -> Response {
        let path = &call.path;
        let mut names = match self.members(path) {
            Ok(n) => n,
            Err(e) => return status(io_status(&e)),
        };
        names.sort();
        let title = escape(path.as_str()).into_owned();
        let mut s = format!(
            "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>{title}</title></head>\
             <body><h1>{title}</h1><ul>"
        );
        if let Some(parent) = path.parent() {
            let _ = write!(
                s,
                "<li><a href=\"{}\">../</a></li>",
                escape(&self.href(&parent, true))
            );
        }
        let mut shown = 0usize;
        let mut truncated = false;
        for n in names {
            if path.is_root() && n == crate::res::META {
                continue;
            }
            let Some(child) = path.join(&n) else { continue };
            if !self.can_read(call, &child) {
                continue;
            }
            if shown >= self.max_responses {
                truncated = true;
                break;
            }
            let dir = self.fs.metadata(&child).is_ok_and(|m| m.is_dir);
            let _ = write!(
                s,
                "<li><a href=\"{}\">{}{}</a></li>",
                escape(&self.href(&child, dir)),
                escape(&n),
                if dir { "/" } else { "" }
            );
            shown += 1;
        }
        s.push_str("</ul>");
        if truncated {
            let _ = write!(
                s,
                "<p>Only the first {} entries are listed.</p>",
                self.max_responses
            );
        }
        s.push_str("</body></html>\n");
        Response::with_body(200, "text/html; charset=utf-8", s.into_bytes())
    }

    // --- PUT ---------------------------------------------------------------------------------

    /// Everything a `PUT` checks before it takes the body: whether the resource existed.
    pub(crate) fn put_prepare(&self, call: &Call<'_>) -> Result<bool, Refusal> {
        let path = &call.path;
        if call.req.headers.get("content-range").is_some() {
            return Err(Box::new(status(400)));
        }
        let write = self.need(call, path, Privilege::WriteContent);
        let bind = self.need_parent(call, path, Privilege::Bind);
        let existing = self.meta(path).map_err(refuse)?;
        if existing.is_some() { write } else { bind }?;
        if existing.as_ref().is_some_and(|m| m.is_dir) {
            return Err(Box::new(status(405).header("allow", ALLOW)));
        }
        self.parent_ok(path).map_err(refuse)?;
        if let Some(r) = preconditions(call.req, existing.as_ref(), false) {
            return Err(Box::new(r));
        }
        if let Err(root) = self.locks.check(path, false, &call.tokens) {
            return Err(Box::new(self.locked(&root)));
        }
        if existing.is_none() {
            if let Err(root) = self.locks.check_member(path, &call.tokens) {
                return Err(Box::new(self.locked(&root)));
            }
        }
        if !self.auto_version
            && self
                .versions
                .vcr(path)
                .is_some_and(|v| v.checked_out.is_none())
        {
            return Err(Box::new(dav_error(
                409,
                "<D:cannot-modify-version-controlled-content/>",
            )));
        }
        Ok(existing.is_some())
    }

    /// What a `PUT` does once the content is in place.
    pub(crate) fn put_finish(&self, call: &Call<'_>, existed: bool) -> Response {
        let path = &call.path;
        if !existed {
            self.set_owner(call, path);
        }
        if let Some(v) = self.versions.vcr(path).filter(|v| v.checked_out.is_none()) {
            // A checked-in file written to: a new version (auto-versioning).
            if let Ok(c) = self.fs.read(path) {
                match self.versions.add(
                    v.history,
                    crate::version::NewVersion {
                        content: Some(c),
                        preds: vec![v.checked_in],
                        creator: call.user.clone(),
                        ..crate::version::NewVersion::default()
                    },
                ) {
                    Ok(n) => {
                        self.versions.update_vcr(path, |x| x.checked_in = n);
                    }
                    Err(e) => return status(io_status(&e)),
                }
            }
        }
        let mut r = status(if existed { 204 } else { 201 });
        if let Ok(m) = self.fs.metadata(path) {
            r.headers.set("etag", m.etag());
        }
        r
    }

    pub(crate) fn put(&self, call: &Call<'_>) -> Response {
        let existed = tri!(self.put_prepare(call));
        if self.max_put.is_some_and(|m| call.req.body.len() as u64 > m) {
            return status(413);
        }
        let res = self.fs.write(&call.path, &call.req.body);
        if let Some(hook) = &self.on_put {
            hook(&call.path, call.req.body.len() as u64, res.as_ref().err());
        }
        if let Err(e) = res {
            return status(io_status(&e));
        }
        self.put_finish(call, existed)
    }

    // --- DELETE ------------------------------------------------------------------------------

    /// Deletes `path` and all below it, members first; a member that fails is reported in
    /// `failed` and keeps its ancestors. Returns whether `path` is gone.
    pub(crate) fn delete_tree(
        &self,
        path: &DavPath,
        dir: bool,
        failed: &mut Vec<(DavPath, u16)>,
    ) -> bool {
        if dir {
            let names = match self.fs.read_dir(path) {
                Ok(n) => n,
                Err(e) => {
                    failed.push((path.clone(), io_status(&e)));
                    return false;
                }
            };
            let mut all = true;
            for n in names {
                let Some(child) = path.join(&n) else { continue };
                let child_dir = match self.fs.metadata(&child) {
                    Ok(m) => m.is_dir,
                    Err(e) => {
                        failed.push((child, io_status(&e)));
                        all = false;
                        continue;
                    }
                };
                all &= self.delete_tree(&child, child_dir, failed);
            }
            if !all {
                return false;
            }
        }
        let res = if dir {
            self.fs.remove_dir(path)
        } else {
            self.fs.remove_file(path)
        };
        match res {
            Ok(()) => {
                self.props.remove_tree(path);
                self.locks.remove_tree(path);
                self.acls.remove_tree(path);
                self.versions.remove_tree(path);
                true
            }
            Err(e) => {
                failed.push((path.clone(), io_status(&e)));
                false
            }
        }
    }

    pub(crate) fn delete(&self, call: &Call<'_>) -> Response {
        let path = &call.path;
        if path.is_root() {
            return status(403);
        }
        tri!(self.need_parent(call, path, Privilege::Unbind));
        let meta = match self.meta(path) {
            Ok(Some(m)) => m,
            Ok(None) => return status(404),
            Err(c) => return status(c),
        };
        if meta.is_dir
            && call
                .req
                .headers
                .get("depth")
                .is_some_and(|d| !d.trim().eq_ignore_ascii_case("infinity"))
        {
            return status(400);
        }
        if meta.is_dir {
            tri!(self.need(call, path, Privilege::Unbind));
        }
        if let Some(r) = preconditions(call.req, Some(&meta), false) {
            return r;
        }
        if let Err(root) = self
            .locks
            .check(path, true, &call.tokens)
            .and_then(|()| self.locks.check_member(path, &call.tokens))
        {
            return self.locked(&root);
        }
        let mut failed = Vec::new();
        if self.delete_tree(path, meta.is_dir, &mut failed) {
            status(204)
        } else if failed.len() == 1 && failed[0].0 == *path {
            status(failed[0].1)
        } else {
            multistatus(&self.prefix, &failed)
        }
    }

    // --- MKCOL -------------------------------------------------------------------------------

    pub(crate) fn mkcol(&self, call: &Call<'_>) -> Response {
        let path = &call.path;
        if !call.req.body.is_empty() {
            return status(415);
        }
        tri!(self.need_parent(call, path, Privilege::Bind));
        if let Err(c) = self.parent_ok(path) {
            return status(c);
        }
        match self.meta(path) {
            Ok(Some(_)) => return status(405).header("allow", ALLOW),
            Ok(None) => {}
            Err(c) => return status(c),
        }
        if let Err(root) = self
            .locks
            .check(path, false, &call.tokens)
            .and_then(|()| self.locks.check_member(path, &call.tokens))
        {
            return self.locked(&root);
        }
        match self.fs.create_dir(path) {
            Ok(()) => {
                self.set_owner(call, path);
                status(201)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                status(405).header("allow", ALLOW)
            }
            Err(e) => status(io_status(&e)),
        }
    }

    // --- COPY, MOVE --------------------------------------------------------------------------

    /// Copies `from` (and, with `deep`, all below it) to `to`, which does not exist; failures
    /// go to `failed`. With `read`, each member below `from` is copied only if the requester
    /// may read it (403 for it otherwise), as `from` itself was checked: a COPY must not
    /// disclose a member an ACL hides. A MOVE, which needs no read privilege, passes `false`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn copy_tree(
        &self,
        call: &Call<'_>,
        from: &DavPath,
        to: &DavPath,
        dir: bool,
        deep: bool,
        read: bool,
        failed: &mut Vec<(DavPath, u16)>,
    ) {
        let res = if dir {
            self.fs.create_dir(to)
        } else {
            self.fs.copy_file(from, to)
        };
        if let Err(e) = res {
            failed.push((to.clone(), io_status(&e)));
            return;
        }
        self.props.copy_tree(from, to, false);
        self.set_owner(call, to);
        if !(dir && deep) {
            return;
        }
        let names = match self.fs.read_dir(from) {
            Ok(n) => n,
            Err(e) => {
                failed.push((from.clone(), io_status(&e)));
                return;
            }
        };
        for n in names {
            let (Some(a), Some(b)) = (from.join(&n), to.join(&n)) else {
                continue;
            };
            if read && self.need(call, &a, Privilege::Read).is_err() {
                failed.push((b, 403));
                continue;
            }
            match self.fs.metadata(&a) {
                Ok(m) => self.copy_tree(call, &a, &b, m.is_dir, true, read, failed),
                Err(e) => failed.push((b, io_status(&e))),
            }
        }
    }

    pub(crate) fn copy_move(&self, call: &Call<'_>, moving: bool) -> Response {
        let src = &call.path;
        let req = call.req;
        let Some(dest) = req.headers.get("destination") else {
            return status(400);
        };
        let dest = match self.uri_to_path(req, dest) {
            Ok(d) => d,
            Err(c) => return status(c),
        };
        if self.hidden(&dest) || (!self.extensions && crate::res::is_meta(&dest)) {
            return status(403);
        }
        let overwrite = match req.headers.get("overwrite").map(str::trim) {
            None | Some("T" | "t") => true,
            Some("F" | "f") => false,
            Some(_) => return status(400),
        };
        let deep = match req.headers.get("depth").map(str::trim) {
            None => true,
            Some(d) if d.eq_ignore_ascii_case("infinity") => true,
            Some("0") if !moving => false,
            Some(_) => return status(400),
        };
        let meta = match self.meta(src) {
            Ok(Some(m)) => m,
            Ok(None) => return status(404),
            Err(c) => return status(c),
        };
        if *src == dest || (meta.is_dir && src.contains(&dest)) || dest.contains(src) {
            return status(403);
        }
        if let Err(c) = self.parent_ok(&dest) {
            return status(c);
        }
        let dest_meta = match self.meta(&dest) {
            Ok(m) => m,
            Err(c) => return status(c),
        };
        if dest_meta.is_some() && !overwrite {
            return status(412);
        }
        if moving {
            tri!(self.need_parent(call, src, Privilege::Unbind));
            if meta.is_dir {
                tri!(self.need(call, src, Privilege::Unbind));
            }
        } else {
            tri!(self.need(call, src, Privilege::Read));
        }
        tri!(self.need_parent(call, &dest, Privilege::Bind));
        if dest_meta.is_some() {
            tri!(self.need_parent(call, &dest, Privilege::Unbind));
            if dest_meta.as_ref().is_some_and(|m| m.is_dir) {
                tri!(self.need(call, &dest, Privilege::Unbind));
            }
        }
        let mut checks = Vec::new();
        if moving {
            checks.push(self.locks.check(src, true, &call.tokens));
            checks.push(self.locks.check_member(src, &call.tokens));
        }
        checks.push(self.locks.check(&dest, dest_meta.is_some(), &call.tokens));
        checks.push(self.locks.check_member(&dest, &call.tokens));
        if let Some(Err(root)) = checks.into_iter().find(Result::is_err) {
            return self.locked(&root);
        }
        let mut failed = Vec::new();
        if let Some(dm) = &dest_meta {
            if !self.delete_tree(&dest, dm.is_dir, &mut failed) {
                return multistatus(&self.prefix, &failed);
            }
        }
        if moving {
            match self.fs.rename(src, &dest) {
                Ok(()) => {
                    self.props.move_tree(src, &dest);
                    self.acls.move_tree(src, &dest);
                    self.versions.move_tree(src, &dest);
                    self.locks.remove_tree(src);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::Unsupported | io::ErrorKind::CrossesDevices
                    ) =>
                {
                    self.copy_tree(call, src, &dest, meta.is_dir, true, false, &mut failed);
                    if failed.is_empty() {
                        self.acls.move_tree(src, &dest);
                        self.versions.move_tree(src, &dest);
                        self.delete_tree(src, meta.is_dir, &mut failed);
                    }
                }
                Err(e) => return status(io_status(&e)),
            }
        } else {
            self.copy_tree(call, src, &dest, meta.is_dir, deep, true, &mut failed);
        }
        if !failed.is_empty() {
            if failed.len() == 1 && failed[0].0 == dest {
                return status(failed[0].1);
            }
            return multistatus(&self.prefix, &failed);
        }
        status(if dest_meta.is_some() { 204 } else { 201 })
    }

    // --- PROPFIND ----------------------------------------------------------------------------

    pub(crate) fn parse_find(body: &[u8]) -> Option<Find> {
        if body.iter().all(u8::is_ascii_whitespace) {
            return Some(Find::AllProp);
        }
        let root = xml::parse(body).ok()?;
        if !root.is(DAV, "propfind") {
            return None;
        }
        if root.child(DAV, "propname").is_some() {
            Some(Find::PropName)
        } else if root.child(DAV, "allprop").is_some() {
            // `DAV:include` names live properties that allprop leaves out.
            let mut extra: Vec<Name> = root
                .child(DAV, "include")
                .map(|i| i.elements().map(|e| e.name.clone()).collect())
                .unwrap_or_default();
            if extra.is_empty() {
                Some(Find::AllProp)
            } else {
                let mut names: Vec<Name> = LIVE.iter().map(|l| Name::new(DAV, *l)).collect();
                names.append(&mut extra);
                Some(Find::Prop(names))
            }
        } else {
            root.child(DAV, "prop")
                .map(|p| Find::Prop(p.elements().map(|e| e.name.clone()).collect()))
        }
    }

    pub(crate) fn propfind(&self, call: &Call<'_>) -> Answer {
        let path = &call.path;
        let depth = match call.req.headers.get("depth").map(str::trim) {
            Some("0") => Depth::Zero,
            Some("1") => Depth::One,
            None => Depth::Infinity,
            Some(d) if d.eq_ignore_ascii_case("infinity") => Depth::Infinity,
            Some(_) => return status(400).into(),
        };
        if matches!(depth, Depth::Infinity) && !self.infinite_depth {
            return dav_error(403, "<D:propfind-finite-depth/>").into();
        }
        let Some(find) = Self::parse_find(&call.req.body) else {
            return status(400).into();
        };
        if let Err(r) = self.need(call, path, Privilege::Read) {
            return (*r).into();
        }
        let meta = match self.meta(path) {
            Ok(Some(m)) => m,
            Ok(None) => return status(404).into(),
            Err(c) => return status(c).into(),
        };
        let mut found = vec![(path.clone(), meta)];
        let max = match depth {
            Depth::Zero => 0,
            Depth::One => 1,
            Depth::Infinity => usize::MAX,
        };
        // One more than the bound, to tell a tree that fills it from one larger.
        let cap = self.max_responses.saturating_add(1);
        if found[0].1.is_dir {
            self.walk_upto(call, path, max, &mut found, cap);
        }
        let cut = found.len() > self.max_responses;
        if cut {
            found.truncate(self.max_responses);
        }
        let mut list = Listing::new(call, find, found, cut);
        if list.found.len() > STREAM_MIN {
            Answer::List(Box::new(list))
        } else {
            // Under the regions the request holds already.
            let mut s = String::new();
            self.fill(&mut list, call, &mut s, usize::MAX);
            xml_response(207, s).into()
        }
    }

    /// Writes `list`'s next resources to `out`, `limit` bytes or a little more (the head first,
    /// the end last); `true` once the whole multistatus is written. The resources' properties
    /// are read under the request's regions, taken for this piece alone.
    pub(crate) fn list_more(&self, list: &mut Listing, out: &mut String, limit: usize) -> bool {
        let req = list.req.clone();
        let call = list.call(&req);
        let _held = self.regions.take(self.regions_for(&call));
        self.fill(list, &call, out, limit)
    }

    /// [`list_more`](Self::list_more) under regions held already, as `call`.
    fn fill(&self, list: &mut Listing, call: &Call<'_>, out: &mut String, limit: usize) -> bool {
        if !list.begun {
            list.begun = true;
            out.push_str(&xml_head());
            out.push_str("<D:multistatus xmlns:D=\"DAV:\">");
        }
        while out.len() < limit {
            let Some((p, m)) = list.found.get(list.next) else {
                break;
            };
            if self.can_read(call, p) {
                self.write_response(out, call, p, m, &list.find, list.now);
            } else {
                let _ = write!(
                    out,
                    "<D:response><D:href>{}</D:href><D:status>{}</D:status></D:response>",
                    escape(&self.href(p, m.is_dir)),
                    status_line(403)
                );
            }
            list.next += 1;
        }
        if list.next < list.found.len() {
            return false;
        }
        if list.cut {
            let collection = self.fs.metadata(&call.path).is_ok_and(|m| m.is_dir);
            let _ = write!(
                out,
                "<D:response><D:href>{}</D:href><D:status>{}</D:status></D:response>",
                escape(&self.href(&call.path, collection)),
                status_line(507)
            );
        }
        out.push_str("</D:multistatus>");
        true
    }

    /// Adds the members below `path`, `depth` levels down, to `out` (members whose metadata
    /// cannot be read are left out).
    pub(crate) fn walk(
        &self,
        call: &Call<'_>,
        path: &DavPath,
        depth: usize,
        out: &mut Vec<(DavPath, Metadata)>,
    ) {
        self.walk_upto(call, path, depth, out, usize::MAX);
    }

    /// [`walk`](Self::walk), stopping once `out` holds `cap` entries.
    pub(crate) fn walk_upto(
        &self,
        call: &Call<'_>,
        path: &DavPath,
        depth: usize,
        out: &mut Vec<(DavPath, Metadata)>,
        cap: usize,
    ) {
        if depth == 0 || out.len() >= cap {
            return;
        }
        let Ok(mut names) = self.members(path) else {
            return;
        };
        names.sort();
        for n in names {
            if out.len() >= cap {
                return;
            }
            if path.is_root() && n == crate::res::META {
                continue;
            }
            let Some(child) = path.join(&n) else { continue };
            let Ok(m) = self.fs.metadata(&child) else {
                continue;
            };
            let dir = m.is_dir;
            out.push((child.clone(), m));
            if dir && self.can_read(call, &child) {
                self.walk_upto(call, &child, depth - 1, out, cap);
            }
        }
    }

    /// A scalar live property as plain text (for SEARCH and the XML of those properties).
    pub(crate) fn live_text(&self, local: &str, path: &DavPath, m: &Metadata) -> Option<String> {
        match local {
            "creationdate" => m.created.and_then(rfc3339),
            "getlastmodified" => m.modified.and_then(unix_secs).map(format_http_date),
            "getcontentlength" if !m.is_dir => Some(m.len.to_string()),
            "getcontenttype" if !m.is_dir => Some(self.content_type(path)),
            "getetag" if !m.is_dir => Some(m.etag()),
            _ => None,
        }
    }

    pub(crate) fn hrefs(&self, paths: impl IntoIterator<Item = String>) -> String {
        let mut s = String::new();
        for h in paths {
            let _ = write!(s, "<D:href>{}</D:href>", escape(&h));
        }
        s
    }

    pub(crate) fn live_value(
        &self,
        call: &Call<'_>,
        local: &str,
        path: &DavPath,
        m: &Metadata,
        now: Instant,
    ) -> Live {
        let user = call.user.as_deref();
        let v = |s: String| Live::Value(s);
        match local {
            "resourcetype" => v(if m.is_dir {
                "<D:collection/>".to_owned()
            } else {
                String::new()
            }),
            "creationdate" | "getlastmodified" | "getcontentlength" | "getcontenttype"
            | "getetag" => match self.live_text(local, path, m) {
                Some(t) => v(escape(&t).into_owned()),
                None => Live::Absent,
            },
            "supportedlock" => v("<D:lockentry><D:lockscope><D:exclusive/></D:lockscope>\
                 <D:locktype><D:write/></D:locktype></D:lockentry>\
                 <D:lockentry><D:lockscope><D:shared/></D:lockscope>\
                 <D:locktype><D:write/></D:locktype></D:lockentry>"
                .to_owned()),
            "lockdiscovery" => {
                let mut s = String::new();
                for l in self.locks.covering(path) {
                    self.write_activelock(&mut s, &l, now);
                }
                v(s)
            }
            "quota-available-bytes" | "quota-used-bytes" => match self.fs.quota(path) {
                Ok(Some(q)) => {
                    if local == "quota-used-bytes" {
                        v(q.used.to_string())
                    } else {
                        match q.available {
                            Some(a) => v(a.to_string()),
                            None => Live::Absent,
                        }
                    }
                }
                _ => Live::Absent,
            },
            "owner" => match self.acls.owner(path) {
                Some(u) => v(self.hrefs([acl::user_href(&self.principals, &u)])),
                None => v(String::new()),
            },
            "acl" => {
                if !self.acls.open() && !self.acls.allows(path, user, Privilege::ReadAcl) {
                    return Live::Forbidden;
                }
                let mut s = String::new();
                for (ace, from) in self.acls.effective(path) {
                    let _ = write!(
                        s,
                        "<D:ace><D:principal>{}</D:principal><D:{}>",
                        acl::principal_xml(&ace.principal, &self.principals),
                        if ace.grant { "grant" } else { "deny" }
                    );
                    for p in &ace.privileges {
                        let _ = write!(s, "<D:privilege><D:{}/></D:privilege>", p.name());
                    }
                    let _ = write!(s, "</D:{}>", if ace.grant { "grant" } else { "deny" });
                    if ace.protected {
                        s.push_str("<D:protected/>");
                    }
                    match from {
                        Some(f) if f != *path => {
                            let dir = self.fs.metadata(&f).is_ok_and(|m| m.is_dir);
                            let _ = write!(
                                s,
                                "<D:inherited>{}</D:inherited>",
                                self.hrefs([self.href(&f, dir)])
                            );
                        }
                        None if !ace.protected => s.push_str("<D:protected/>"),
                        _ => {}
                    }
                    s.push_str("</D:ace>");
                }
                v(s)
            }
            "current-user-privilege-set" => {
                if !self.acls.open()
                    && !self
                        .acls
                        .allows(path, user, Privilege::ReadCurrentUserPrivilegeSet)
                {
                    return Live::Forbidden;
                }
                let mut s = String::new();
                for p in self.acls.privileges(path, user) {
                    let _ = write!(s, "<D:privilege><D:{}/></D:privilege>", p.name());
                }
                v(s)
            }
            "supported-privilege-set" => v(acl::supported_privilege_set()),
            "acl-restrictions" => v(String::new()),
            "inherited-acl-set" => {
                let mut hs = Vec::new();
                let mut at = path.parent();
                while let Some(p) = at {
                    if self.acls.own(&p).is_some() {
                        hs.push(self.href(&p, true));
                    }
                    at = p.parent();
                }
                v(self.hrefs(hs))
            }
            "principal-collection-set" => v(self.hrefs([self.principals.clone()])),
            "current-user-principal" => v(match user {
                Some(u) => self.hrefs([acl::user_href(&self.principals, u)]),
                None => "<D:unauthenticated/>".to_owned(),
            }),
            "supported-query-grammar-set" if m.is_dir => v(search::GRAMMARS.to_owned()),
            _ => match self.vcr_live(call, local, path, m.is_dir) {
                Some(l) => l,
                None => self.res_live(
                    call,
                    &crate::res::Res::Fs(path.clone(), m.clone()),
                    local,
                    now,
                ),
            },
        }
    }

    pub(crate) fn write_activelock(&self, s: &mut String, l: &Lock, now: Instant) {
        let collection = self.fs.metadata(&l.root).is_ok_and(|m| m.is_dir);
        let _ = write!(
            s,
            "<D:activelock><D:locktype><D:write/></D:locktype><D:lockscope>{}</D:lockscope>\
             <D:depth>{}</D:depth>{}<D:timeout>{}</D:timeout>\
             <D:locktoken><D:href>{}</D:href></D:locktoken>\
             <D:lockroot><D:href>{}</D:href></D:lockroot></D:activelock>",
            if l.exclusive {
                "<D:exclusive/>"
            } else {
                "<D:shared/>"
            },
            if l.deep { "infinity" } else { "0" },
            l.owner.as_deref().unwrap_or(""),
            match l.remaining(now) {
                Some(d) => format!("Second-{}", d.as_secs() + u64::from(d.subsec_nanos() > 0)),
                None => "Infinite".to_owned(),
            },
            escape(&l.token),
            escape(&self.href(&l.root, collection)),
        );
    }

    /// One `DAV:response` with the properties `find` asks for.
    pub(crate) fn write_response(
        &self,
        s: &mut String,
        call: &Call<'_>,
        path: &DavPath,
        m: &Metadata,
        find: &Find,
        now: Instant,
    ) {
        let dead = self.props.get(path);
        let mut groups: [(u16, String); 3] = [
            (200, String::new()),
            (403, String::new()),
            (404, String::new()),
        ];
        let dav_prop = |out: &mut String, local: &str, value: &str| {
            if value.is_empty() {
                let _ = write!(out, "<D:{local}/>");
            } else {
                let _ = write!(out, "<D:{local}>{value}</D:{local}>");
            }
        };
        match find {
            Find::AllProp | Find::PropName => {
                let names = matches!(find, Find::PropName);
                for local in LIVE {
                    if let Live::Value(v) = self.live_value(call, local, path, m, now) {
                        dav_prop(&mut groups[0].1, local, if names { "" } else { &v });
                    }
                }
                for d in &dead {
                    if is_live(&d.name) {
                        continue;
                    }
                    if names {
                        xml::write_element(&mut groups[0].1, &Element::new(d.name.clone()), "");
                    } else {
                        xml::write_element(&mut groups[0].1, d, "");
                    }
                }
            }
            Find::Prop(want) => {
                for n in want {
                    let live = if is_live(n) {
                        self.live_value(call, &n.local, path, m, now)
                    } else {
                        Live::Absent
                    };
                    match live {
                        Live::Value(v) => dav_prop(&mut groups[0].1, &n.local, &v),
                        Live::Forbidden => dav_prop(&mut groups[1].1, &n.local, ""),
                        Live::Absent => {
                            if let Some(d) = dead.iter().find(|d| d.name == *n) {
                                xml::write_element(&mut groups[0].1, d, "");
                            } else if n.ns == DAV {
                                dav_prop(&mut groups[2].1, &n.local, "");
                            } else {
                                xml::write_element(&mut groups[2].1, &Element::new(n.clone()), "");
                            }
                        }
                    }
                }
            }
        }
        let _ = write!(
            s,
            "<D:response><D:href>{}</D:href>",
            escape(&self.href(path, m.is_dir))
        );
        for (code, props) in &groups {
            if !props.is_empty() || (*code == 200 && matches!(find, Find::AllProp | Find::PropName))
            {
                let _ = write!(
                    s,
                    "<D:propstat><D:prop>{props}</D:prop><D:status>{}</D:status></D:propstat>",
                    status_line(*code)
                );
            }
        }
        s.push_str("</D:response>");
    }

    // --- PROPPATCH ---------------------------------------------------------------------------

    pub(crate) fn proppatch(&self, call: &Call<'_>) -> Response {
        let path = &call.path;
        tri!(self.need(call, path, Privilege::WriteProperties));
        let meta = match self.meta(path) {
            Ok(Some(m)) => m,
            Ok(None) => return status(404),
            Err(c) => return status(c),
        };
        if let Err(root) = self.locks.check(path, false, &call.tokens) {
            return self.locked(&root);
        }
        let Ok(root) = xml::parse(&call.req.body) else {
            return status(400);
        };
        if !root.is(DAV, "propertyupdate") {
            return status(400);
        }
        let mut ops = Vec::new();
        for op in root.elements() {
            let set = if op.is(DAV, "set") {
                true
            } else if op.is(DAV, "remove") {
                false
            } else {
                continue;
            };
            for prop in op.elements().filter(|e| e.is(DAV, "prop")) {
                for p in prop.elements() {
                    ops.push(if set {
                        Patch::Set(p.clone())
                    } else {
                        Patch::Remove(p.name.clone())
                    });
                }
            }
        }
        if ops.is_empty() || ops.len() > MAX_PROPPATCH_OPS {
            return status(400);
        }
        let name_of = |op: &Patch| match op {
            Patch::Set(e) => e.name.clone(),
            Patch::Remove(n) => n.clone(),
        };
        let fails = ops.iter().any(|op| is_live(&name_of(op)));
        let mut results: Vec<(Name, u16)> = ops
            .iter()
            .map(|op| {
                let n = name_of(op);
                let code = if is_live(&n) {
                    403
                } else if fails {
                    424
                } else {
                    200
                };
                (n, code)
            })
            .collect();
        results.dedup();
        if !fails && self.props.patch(path, ops).is_err() {
            return status(507);
        }
        let mut s = xml_head();
        let _ = write!(
            s,
            "<D:multistatus xmlns:D=\"DAV:\"><D:response><D:href>{}</D:href>",
            escape(&self.href(path, meta.is_dir))
        );
        for code in [200, 403, 424] {
            let mut props = String::new();
            for (n, c) in &results {
                if *c != code {
                    continue;
                }
                if n.ns == DAV {
                    let _ = write!(props, "<D:{}/>", n.local);
                } else {
                    xml::write_element(&mut props, &Element::new(n.clone()), "");
                }
            }
            if !props.is_empty() {
                let _ = write!(
                    s,
                    "<D:propstat><D:prop>{props}</D:prop><D:status>{}</D:status></D:propstat>",
                    status_line(code)
                );
            }
        }
        s.push_str("</D:response></D:multistatus>");
        xml_response(207, s)
    }

    // --- LOCK, UNLOCK ------------------------------------------------------------------------

    pub(crate) fn lock_body(&self, lock: &Lock) -> String {
        let mut s = xml_head();
        s.push_str("<D:prop xmlns:D=\"DAV:\"><D:lockdiscovery>");
        self.write_activelock(&mut s, lock, Instant::now());
        s.push_str("</D:lockdiscovery></D:prop>");
        s
    }

    pub(crate) fn lock(&self, call: &Call<'_>) -> Response {
        let (req, path) = (call.req, &call.path);
        let timeout = parse_timeout(
            req.headers.get("timeout"),
            self.default_timeout,
            self.max_timeout,
        );
        if req.body.iter().all(u8::is_ascii_whitespace) {
            // A refresh: the lock's token comes in the `If` header.
            tri!(self.need(call, path, Privilege::WriteContent));
            for t in &call.tokens {
                if let Ok(Some(l)) = self.locks.sys.get(t) {
                    if l.covers(path) {
                        tri!(self.need(call, &l.root, Privilege::WriteContent));
                    }
                }
                match self.locks.sys.refresh(t, path, Some(timeout)) {
                    Ok(Some(l)) => return xml_response(200, self.lock_body(&l)),
                    Ok(None) => {}
                    Err(e) => return self.locked(&e),
                }
            }
            if call.foreign {
                // The lock is another user's.
                return status(403);
            }
            return dav_error(412, "<D:lock-token-submitted/>");
        }
        let Ok(info) = xml::parse(&req.body) else {
            return status(400);
        };
        if !info.is(DAV, "lockinfo") {
            return status(400);
        }
        let exclusive = match info.child(DAV, "lockscope") {
            Some(s) if s.child(DAV, "exclusive").is_some() => true,
            Some(s) if s.child(DAV, "shared").is_some() => false,
            _ => return status(400),
        };
        if !info
            .child(DAV, "locktype")
            .is_some_and(|t| t.child(DAV, "write").is_some())
        {
            return status(400);
        }
        let owner = info.child(DAV, "owner").map(Element::to_xml);
        let deep = match req.headers.get("depth").map(str::trim) {
            None => true,
            Some(d) if d.eq_ignore_ascii_case("infinity") => true,
            Some("0") => false,
            Some(_) => return status(400),
        };
        let write = self.need(call, path, Privilege::WriteContent);
        let bind = self.need_parent(call, path, Privilege::Bind);
        let existing = match self.meta(path) {
            Ok(m) => m,
            Err(c) => return status(c),
        };
        tri!(if existing.is_some() { write } else { bind });
        if existing.is_none() {
            if let Err(c) = self.parent_ok(path) {
                return status(c);
            }
            if let Err(root) = self.locks.check_member(path, &call.tokens) {
                return self.locked(&root);
            }
        }
        let lock = match self.locks.sys.lock(NewLock {
            root: path.clone(),
            deep,
            exclusive,
            owner,
            principal: call.user.clone(),
            timeout: Some(timeout),
        }) {
            Ok(l) => l,
            Err(e) => return self.locked(&e),
        };
        if existing.is_none() {
            // Locking an unmapped URL makes an empty resource there (RFC 4918 section 7.3).
            if let Err(e) = self.fs.write(path, b"") {
                let _ = self.locks.sys.unlock(&lock.token, path);
                return status(io_status(&e));
            }
            self.set_owner(call, path);
        }
        let code = if existing.is_some() { 200 } else { 201 };
        xml_response(code, self.lock_body(&lock)).header("lock-token", format!("<{}>", lock.token))
    }

    pub(crate) fn unlock(&self, call: &Call<'_>) -> Response {
        let Some(token) = call
            .req
            .headers
            .get("lock-token")
            .map(str::trim)
            .and_then(|t| t.strip_prefix('<'))
            .and_then(|t| t.strip_suffix('>'))
        else {
            return status(400);
        };
        tri!(self.need(call, &call.path, Privilege::Unlock));
        // One lookup: the lock, whether it covers the URL and whose it is; then its release.
        let l = match self.locks.sys.get(token) {
            Err(e) => return self.locked(&e),
            Ok(Some(l)) if l.covers(&call.path) => l,
            Ok(_) => return dav_error(409, "<D:lock-token-matches-request-uri/>"),
        };
        if l.principal != call.user {
            // Another user's lock (RFC 4918 section 6.4).
            return status(403);
        }
        match self.locks.sys.release(&l) {
            Ok(true) => status(204),
            Ok(false) => dav_error(409, "<D:lock-token-matches-request-uri/>"),
            Err(e) => self.locked(&e),
        }
    }

    // --- ACL ---------------------------------------------------------------------------------

    pub(crate) fn acl(&self, call: &Call<'_>) -> Response {
        let path = &call.path;
        tri!(self.need(call, path, Privilege::WriteAcl));
        match self.meta(path) {
            Ok(Some(_)) => {}
            Ok(None) => return status(404),
            Err(c) => return status(c),
        }
        if let Err(root) = self.locks.check(path, false, &call.tokens) {
            return self.locked(&root);
        }
        let Ok(root) = xml::parse(&call.req.body) else {
            return status(400);
        };
        if !root.is(DAV, "acl") {
            return status(400);
        }
        let mut aces = Vec::new();
        for el in root.elements().filter(|e| e.is(DAV, "ace")) {
            if el.child(DAV, "invert").is_some() {
                return dav_error(403, "<D:no-invert/>");
            }
            if el.child(DAV, "inherited").is_some() {
                return dav_error(403, "<D:no-inherited-ace-conflict/>");
            }
            let Some(principal) = el
                .child(DAV, "principal")
                .and_then(|p| acl::parse_principal(p, &self.principals, &self.acls.directory))
            else {
                return dav_error(403, "<D:recognized-principal/>");
            };
            let (grant, list) = match (el.child(DAV, "grant"), el.child(DAV, "deny")) {
                (Some(g), None) => (true, g),
                (None, Some(d)) => (false, d),
                _ => return status(400),
            };
            let mut privileges = Vec::new();
            for pv in list.elements().filter(|e| e.is(DAV, "privilege")) {
                let Some(inner) = pv.elements().next() else {
                    return status(400);
                };
                match (inner.name.ns == DAV)
                    .then(|| Privilege::from_name(&inner.name.local))
                    .flatten()
                {
                    Some(p) => privileges.push(p),
                    None => return dav_error(403, "<D:not-supported-privilege/>"),
                }
            }
            if privileges.is_empty() {
                return status(400);
            }
            let mut ace = if grant {
                Ace::grant(principal, &privileges)
            } else {
                Ace::deny(principal, &privileges)
            };
            ace.protected = el.child(DAV, "protected").is_some();
            aces.push(ace);
        }
        // Protected ACEs set on the resource must come back unchanged and no new ACE may be
        // placed ahead of one (the prefix through the last protected ACE is fixed).
        // When the root has no own ACL yet, the server's default ACL applies to it directly.
        let own = self
            .acls
            .own(path)
            .or_else(|| path.is_root().then(|| self.acls.default.clone()));
        if let Some(own) = &own {
            if let Some(last) = own.iter().rposition(|a| a.protected) {
                if aces.len() <= last || aces[..=last] != own[..=last] {
                    return dav_error(403, "<D:no-protected-ace-conflict/>");
                }
            }
        }
        if aces.iter().any(|a| a.protected)
            && !own
                .as_ref()
                .is_some_and(|own| aces.iter().filter(|a| a.protected).all(|a| own.contains(a)))
        {
            return dav_error(403, "<D:no-protected-ace-conflict/>");
        }
        self.acls.set(path, aces);
        status(200)
    }

    // --- SEARCH ------------------------------------------------------------------------------

    pub(crate) fn search(&self, call: &Call<'_>) -> Response {
        let Ok(root) = xml::parse(&call.req.body) else {
            return status(400);
        };
        if root.is(DAV, "query-schema-discovery") {
            if root.child(DAV, "basicsearch").is_none() {
                return dav_error(422, "<D:search-grammar-discovery-supported/>");
            }
            return self.query_schema(call);
        }
        let Some(q) = search::parse(&root) else {
            return dav_error(422, "<D:search-grammar-supported/>");
        };
        let find = match &q.select {
            Select::AllProp => Find::AllProp,
            Select::Prop(n) => Find::Prop(n.clone()),
        };
        let mut hits: Vec<(DavPath, Metadata)> = Vec::new();
        let mut missing: Vec<String> = Vec::new();
        let mut candidates = 0usize;
        let mut truncated = false;
        for sc in &q.scopes {
            let Some(base) = self.scope_path(call, &sc.href) else {
                return dav_error(400, "<D:scope-in-range/>");
            };
            if self.hidden(&base) {
                missing.push(sc.href.clone());
                continue;
            }
            if !self.can_read(call, &base) {
                missing.push(sc.href.clone());
                continue;
            }
            let Ok(Some(m)) = self.meta(&base) else {
                missing.push(sc.href.clone());
                continue;
            };
            let mut found = vec![(base.clone(), m)];
            if found[0].1.is_dir {
                let remaining = self.max_responses.saturating_sub(candidates);
                self.walk_upto(
                    call,
                    &base,
                    sc.depth.unwrap_or(usize::MAX),
                    &mut found,
                    remaining.saturating_add(1),
                );
            }
            let remaining = self.max_responses.saturating_sub(candidates);
            let cut = found.len() > remaining;
            if cut {
                found.truncate(remaining);
            }
            for (p, m) in found {
                candidates += 1;
                if hits.iter().any(|(h, _)| *h == p) || !self.can_read(call, &p) {
                    continue;
                }
                let keep = match &q.cond {
                    None => true,
                    Some(c) => c.eval(&Hit {
                        dav: self,
                        path: &p,
                        meta: &m,
                    }),
                };
                if keep {
                    hits.push((p, m));
                }
            }
            if cut {
                truncated = true;
                break;
            }
        }
        if !q.order.is_empty() {
            type Keyed = (Vec<Option<String>>, (DavPath, Metadata));
            let mut keyed: Vec<Keyed> = hits
                .into_iter()
                .map(|(p, m)| {
                    let h = Hit {
                        dav: self,
                        path: &p,
                        meta: &m,
                    };
                    let keys = q.order.iter().map(|o| h.prop(&o.prop)).collect();
                    (keys, (p, m))
                })
                .collect();
            keyed.sort_by(|a, b| {
                for (i, o) in q.order.iter().enumerate() {
                    let ord = match (&a.0[i], &b.0[i]) {
                        (Some(x), Some(y)) => search::compare(&o.prop, x, y, o.caseless),
                        (Some(_), None) => std::cmp::Ordering::Less,
                        (None, Some(_)) => std::cmp::Ordering::Greater,
                        (None, None) => std::cmp::Ordering::Equal,
                    };
                    let ord = if o.descending { ord.reverse() } else { ord };
                    if ord != std::cmp::Ordering::Equal {
                        return ord;
                    }
                }
                std::cmp::Ordering::Equal
            });
            hits = keyed.into_iter().map(|(_, h)| h).collect();
        }
        if let Some(n) = q.limit {
            hits.truncate(n);
        }
        let now = Instant::now();
        let mut s = xml_head();
        s.push_str("<D:multistatus xmlns:D=\"DAV:\">");
        for (p, m) in &hits {
            self.write_response(&mut s, call, p, m, &find, now);
        }
        for h in missing {
            let _ = write!(
                s,
                "<D:response><D:href>{}</D:href><D:status>{}</D:status></D:response>",
                escape(&h),
                status_line(404)
            );
        }
        if truncated {
            let collection = self.fs.metadata(&call.path).is_ok_and(|m| m.is_dir);
            let _ = write!(
                s,
                "<D:response><D:href>{}</D:href><D:status>{}</D:status></D:response>",
                escape(&self.href(&call.path, collection)),
                status_line(507)
            );
        }
        s.push_str("</D:multistatus>");
        xml_response(207, s)
    }
}

/// One candidate of a SEARCH, as its condition sees it.
struct Hit<'a> {
    dav: &'a Inner,
    path: &'a DavPath,
    meta: &'a Metadata,
}

impl Subject for Hit<'_> {
    fn prop(&self, name: &Name) -> Option<String> {
        if name.ns == DAV {
            if name.local == "resourcetype" {
                return Some(if self.meta.is_dir { "collection" } else { "" }.to_owned());
            }
            if let Some(t) = self.dav.live_text(&name.local, self.path, self.meta) {
                return Some(t);
            }
        }
        self.dav
            .props
            .get(self.path)
            .into_iter()
            .find(|e| e.name == *name)
            .map(|e| e.text_deep())
    }

    fn is_collection(&self) -> bool {
        self.meta.is_dir
    }

    fn contains(&self, text: &str) -> bool {
        if self.meta.is_dir || self.meta.len > self.dav.search_content_max {
            return false;
        }
        let data = match self.dav.fs.read(self.path) {
            Ok(Content::Bytes(b)) => b.to_vec(),
            Ok(Content::File { mut file, .. }) => {
                let mut v = Vec::new();
                if io::Read::read_to_end(&mut file, &mut v).is_err() {
                    return false;
                }
                v
            }
            Err(_) => return false,
        };
        String::from_utf8_lossy(&data)
            .to_lowercase()
            .contains(&text.to_lowercase())
    }
}

pub(crate) fn options() -> Response {
    status(200)
        .header(
            "dav",
            "1, 2, access-control, version-control, checkout-in-place, version-history, \
             workspace, update, label, working-resource, merge, baseline, activity, \
             version-controlled-collection",
        )
        .header("allow", ALLOW)
        .header("dasl", "<DAV:basicsearch>")
        .header("ms-author-via", "DAV")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn propfind_has_a_finite_default_limit() {
        let dav = WebDav::new(crate::MemFs::new());
        assert_eq!(dav.inner.max_responses, DEFAULT_MAX_RESPONSES);
        assert_eq!(dav.inner.max_responses, 10_000);
    }

    #[test]
    fn dates() {
        let t = SystemTime::UNIX_EPOCH + Duration::from_secs(1_764_583_200);
        assert_eq!(rfc3339(t).unwrap(), "2025-12-01T10:00:00Z");
        assert_eq!(
            rfc3339(SystemTime::UNIX_EPOCH + Duration::from_secs(951_782_400)).unwrap(),
            "2000-02-29T00:00:00Z"
        );
    }

    #[test]
    fn ranges() {
        let r = |h| byte_ranges(h, 10, 16);
        assert_eq!(r("bytes=0-4"), Ok(Some(vec![(0, 5)])));
        assert_eq!(r("bytes=5-"), Ok(Some(vec![(5, 5)])));
        assert_eq!(r("bytes=-3"), Ok(Some(vec![(7, 3)])));
        assert_eq!(r("bytes=8-100"), Ok(Some(vec![(8, 2)])));
        assert_eq!(r("bytes=10-"), Err(()));
        assert_eq!(r("bytes=0-1,3-4"), Ok(Some(vec![(0, 2), (3, 2)])));
        // Overlapping and adjacent ones merge; unsatisfiable ones drop.
        assert_eq!(r("bytes=3-4,0-1,2-2,50-"), Ok(Some(vec![(0, 5)])));
        assert_eq!(r("items=0-1"), Ok(None));
        assert_eq!(r("bytes=x-1"), Ok(None));
        assert_eq!(r("bytes=5-2"), Ok(None));
        assert_eq!(byte_ranges("bytes=0-0,2-2,4-4", 10, 2), Ok(None));
    }

    #[test]
    fn etags() {
        assert!(etag_list_matches("\"a\", \"b\"", "\"b\"", false));
        assert!(!etag_list_matches("W/\"b\"", "\"b\"", false));
        assert!(etag_list_matches("W/\"b\"", "\"b\"", true));
        assert!(etag_list_matches("*", "\"b\"", false));
    }

    #[test]
    fn auth_limiter_tracks_source_and_username_with_backoff() {
        let mut lim = AuthLimiter::default();
        let ip1: IpAddr = "10.0.0.1".parse().unwrap();
        let ip2: IpAddr = "10.0.0.2".parse().unwrap();
        let t0 = Instant::now();
        for _ in 0..3 {
            lim.note_failure(t0, Some(ip1), Some("ann"), 3);
        }
        // Locked out by source IP even for another username, and by username even from another IP.
        assert!(lim.retry_after(t0, Some(ip1), Some("other")).is_some());
        assert!(lim.retry_after(t0, Some(ip2), Some("ann")).is_some());
        assert!(lim.retry_after(t0, Some(ip2), Some("other")).is_none());
        // After 1s backoff, lockout clears; one more failure doubles backoff to 2s.
        let t1 = t0 + AUTH_FAIL_BACKOFF;
        assert!(lim.retry_after(t1, Some(ip1), Some("ann")).is_none());
        lim.note_failure(t1, Some(ip1), Some("ann"), 3);
        assert!(
            lim.retry_after(t1 + AUTH_FAIL_BACKOFF, Some(ip1), Some("ann"))
                .is_some()
        );
        assert!(
            lim.retry_after(t1 + AUTH_FAIL_BACKOFF * 2, Some(ip1), Some("ann"))
                .is_none()
        );
        // Success clears both source and username failure state.
        lim.note_success(Some(ip1), "ann");
        assert!(lim.retry_after(t1, Some(ip1), Some("ann")).is_none());
    }
}
