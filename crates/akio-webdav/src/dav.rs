//! The server: [`WebDav`], an [`akio_http::Service`] answering RFC 4918's methods, with access
//! control (RFC 3744), versioning (RFC 3253's core), SEARCH (RFC 5323) and quotas (RFC 4331).

use std::fmt::Write as _;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use akio_http::files::MimeTypes;
use akio_http::message::{format_http_date, reason};
use akio_http::{BodyMode, Context, FileBody, Method, Request, Response, Service, parse_http_date};

use crate::acl::{self, Ace, AclStore, Privilege};
use crate::fs::{Content, FileSystem, Metadata};
use crate::lock::{Cond, Lock, LockManager, NewLock, parse_if, parse_timeout};
use crate::path::{DavPath, PathError, normalize_prefix, uri_path};
use crate::props::{Patch, PropStore};
use crate::region::{Region, Regions};
use crate::search::{self, Select, Subject};
use crate::state::{Parts, StateFile};
use crate::version::{History, VersionStore};
use crate::xml::{self, DAV, Element, Name, escape};

pub(crate) const ALLOW: &str = "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, COPY, MOVE, PROPFIND, \
     PROPPATCH, LOCK, UNLOCK, ACL, SEARCH, REPORT, VERSION-CONTROL, CHECKOUT, CHECKIN, UNCHECKOUT";

const VERSION_ALLOW: &str = "OPTIONS, GET, HEAD, PROPFIND";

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
const LIVE_NAMED: [&str; 19] = [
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
];

fn is_live(n: &Name) -> bool {
    n.ns == DAV && (LIVE.contains(&n.local.as_str()) || LIVE_NAMED.contains(&n.local.as_str()))
}

/// Decides who a request comes from: `Ok(None)` for no credentials, `Ok(Some(user))` for
/// valid ones, `Err(())` for credentials that are wrong (answered 401).
type Authenticator = dyn Fn(&Request) -> Result<Option<String>, ()> + Send + Sync;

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
    pub(crate) locks: LockManager,
    pub(crate) props: PropStore,
    pub(crate) acls: AclStore,
    pub(crate) versions: VersionStore,
    pub(crate) state: Option<StateFile>,
    pub(crate) regions: Regions,
    mime: Arc<MimeTypes>,
    default_timeout: Duration,
    max_timeout: Duration,
    infinite_depth: bool,
    auth: Option<Arc<Authenticator>>,
    realm: String,
    principals: String,
    auto_version: bool,
    pub(crate) max_put: Option<u64>,
    max_ranges: usize,
    search_content_max: u64,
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

impl Inner {
    fn new(fs: Arc<dyn FileSystem>) -> Inner {
        Inner {
            fs,
            prefix: String::new(),
            locks: LockManager::default(),
            props: PropStore::default(),
            acls: AclStore::default(),
            versions: VersionStore::default(),
            state: None,
            regions: Regions::default(),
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

    /// The largest `PUT` body accepted (default: no bound beyond the file system's space);
    /// one larger is answered 413 and leaves the file as it was.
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
            i.versions = versions;
        });
        {
            let i = &dav.inner;
            state.load(&i.parts(), |p| i.fs.metadata(p).is_ok())?;
        }
        Ok(dav.with(|i| i.state = Some(state)))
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
        self.inner.handle(req)
    }
}

impl Service for WebDav {
    fn call(&self, ctx: &mut Context) {
        let inner = self.inner.clone();
        if *ctx.method() == Method::Put {
            crate::upload::start(inner, ctx);
            return;
        }
        if ctx.executor().is_some() {
            let _queued = ctx.detach_to_pool(move |d| {
                let resp = inner.handle(d.req());
                d.respond(resp);
            });
        } else {
            let resp = inner.handle(ctx.req());
            ctx.respond(resp);
        }
    }

    fn body_mode(&self, req: &Request) -> BodyMode {
        if req.method == Method::Put {
            BodyMode::Stream
        } else {
            BodyMode::Buffered
        }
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

pub(crate) fn status(code: u16) -> Response {
    Response::new(code)
}

fn xml_response(code: u16, body: String) -> Response {
    Response::with_body(code, "application/xml; charset=utf-8", body.into_bytes())
}

fn xml_head() -> String {
    "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n".to_owned()
}

/// A `DAV:error` body holding `inner` (precondition elements).
pub(crate) fn dav_error(code: u16, inner: &str) -> Response {
    let mut s = xml_head();
    let _ = write!(s, "<D:error xmlns:D=\"DAV:\">{inner}</D:error>");
    xml_response(code, s)
}

fn status_line(code: u16) -> String {
    format!("HTTP/1.1 {code} {}", reason(code))
}

pub(crate) fn io_status(e: &io::Error) -> u16 {
    match e.kind() {
        io::ErrorKind::NotFound => 404,
        io::ErrorKind::PermissionDenied => 403,
        io::ErrorKind::StorageFull => 507,
        io::ErrorKind::AlreadyExists => 412,
        io::ErrorKind::DirectoryNotEmpty
        | io::ErrorKind::IsADirectory
        | io::ErrorKind::NotADirectory => 409,
        _ => 500,
    }
}

fn multistatus(prefix: &str, failed: &[(DavPath, u16)]) -> Response {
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
fn rfc3339(t: SystemTime) -> Option<String> {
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

fn unix_secs(t: SystemTime) -> Option<u64> {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

fn weak_eq(a: &str, b: &str) -> bool {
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
fn preconditions(req: &Request, meta: Option<&Metadata>, safe: bool) -> Option<Response> {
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

fn read_span(content: &mut Content, off: u64, n: u64) -> io::Result<Vec<u8>> {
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

fn random_hex(n: usize) -> String {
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
    /// The lock tokens the `If` header submitted.
    pub(crate) tokens: Vec<String>,
}

enum Depth {
    Zero,
    One,
    Infinity,
}

#[derive(Clone)]
enum Find {
    AllProp,
    PropName,
    Prop(Vec<Name>),
}

/// A live property's value for one resource.
enum Live {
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
    )
}

impl Inner {
    pub(crate) fn parts(&self) -> Parts<'_> {
        Parts {
            props: &self.props,
            locks: &self.locks,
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

    pub(crate) fn handle(&self, req: &Request) -> Response {
        if req.method.as_str() == "OPTIONS" && req.path() == "*" {
            return options();
        }
        let mut call = tri!(self.begin(req));
        let regions = self.regions_for(&call);
        let held = self.regions.take(regions);
        let resp = self.dispatch(&mut call);
        drop(held);
        if mutating(req.method.as_str()) && resp.status < 400 {
            self.save();
        }
        resp
    }

    /// The target, the user and the version of `req`.
    pub(crate) fn begin<'a>(&self, req: &'a Request) -> Result<Call<'a>, Refusal> {
        let path = match DavPath::parse(req.path(), &self.prefix) {
            Ok(p) => p,
            Err(PathError::OutsidePrefix) => return Err(Box::new(status(404))),
            Err(PathError::Traversal) => return Err(Box::new(status(403))),
            Err(_) => return Err(Box::new(status(400))),
        };
        let user = match &self.auth {
            None => None,
            Some(a) => match a(req) {
                Ok(u) => u,
                Err(()) => return Err(Box::new(self.unauthorized())),
            },
        };
        let version = match req.query_param("version") {
            None => None,
            Some(v) => Some(v.parse::<u32>().map_err(|_| status(400))?),
        };
        Ok(Call {
            req,
            path,
            user,
            version,
            tokens: Vec::new(),
        })
    }

    fn unauthorized(&self) -> Response {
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
        match call.req.method.as_str() {
            "GET" | "HEAD" | "REPORT" | "UNLOCK" => vec![Region::read(p)],
            "PROPFIND" => match call.req.headers.get("depth").map(str::trim) {
                Some("0") => vec![Region::read(p)],
                _ => vec![Region::read_tree(p)],
            },
            "SEARCH" => vec![Region::read_tree(&DavPath::root())],
            "PUT" | "MKCOL" => vec![Region::write(p), parent()],
            "DELETE" => vec![Region::write_tree(p), parent()],
            "PROPPATCH" | "ACL" | "VERSION-CONTROL" | "CHECKOUT" | "CHECKIN" | "UNCHECKOUT" => {
                vec![Region::write(p)]
            }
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

    fn dispatch(&self, call: &mut Call<'_>) -> Response {
        if let Some(h) = call.req.headers.get("if") {
            call.tokens = match self.eval_if(call.req, h, &call.path) {
                Ok(t) => t,
                Err(c) => return status(c),
            };
        }
        let method = call.req.method.as_str();
        if call.version.is_some() && !matches!(method, "GET" | "HEAD" | "PROPFIND" | "OPTIONS") {
            return dav_error(405, "<D:cannot-modify-version/>").header("allow", VERSION_ALLOW);
        }
        let call = &*call;
        match method {
            "OPTIONS" => options(),
            "GET" | "HEAD" => self.get(call),
            "PUT" => self.put(call),
            "DELETE" => self.delete(call),
            "MKCOL" => self.mkcol(call),
            "COPY" => self.copy_move(call, false),
            "MOVE" => self.copy_move(call, true),
            "PROPFIND" => self.propfind(call),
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
            _ => status(405).header("allow", ALLOW),
        }
    }

    pub(crate) fn meta(&self, path: &DavPath) -> Result<Option<Metadata>, u16> {
        match self.fs.metadata(path) {
            Ok(m) => Ok(Some(m)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_status(&e)),
        }
    }

    pub(crate) fn locked(&self, root: &DavPath) -> Response {
        let collection = self.fs.metadata(root).is_ok_and(|m| m.is_dir);
        dav_error(
            423,
            &format!(
                "<D:lock-token-submitted><D:href>{}</D:href></D:lock-token-submitted>",
                escape(&root.href(&self.prefix, collection))
            ),
        )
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

    fn can_read(&self, call: &Call<'_>, path: &DavPath) -> bool {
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
    ) -> Result<Vec<String>, Refusal> {
        self.eval_if(req, h, path).map_err(refuse)
    }

    /// Evaluates an `If` header: 400 when malformed, 412 when no list holds. Otherwise the
    /// lock tokens of the lists that hold, which the request has thereby submitted.
    fn eval_if(&self, req: &Request, h: &str, path: &DavPath) -> Result<Vec<String>, u16> {
        let lists = parse_if(h).ok_or(400u16)?;
        let mut tokens = Vec::new();
        let mut any = false;
        for list in &lists {
            let target = match &list.resource {
                None => Some(path.clone()),
                Some(uri) => self.uri_to_path(req, uri).ok(),
            };
            let Some(target) = target else { continue };
            let etag = self.fs.metadata(&target).ok().map(|m| m.etag());
            let holds = list.conds.iter().all(|(not, c)| {
                let hit = match c {
                    Cond::Token(t) => self.locks.get(t).is_some_and(|l| l.covers(&target)),
                    Cond::Etag(e) => etag.as_deref().is_some_and(|x| weak_eq(x, e)),
                };
                hit != *not
            });
            if holds {
                any = true;
                for (not, c) in &list.conds {
                    if let (false, Cond::Token(t)) = (not, c) {
                        if !tokens.contains(t) {
                            tokens.push(t.clone());
                        }
                    }
                }
            }
        }
        if any { Ok(tokens) } else { Err(412) }
    }

    /// The path a `Destination` or tagged `If` URI names: 400 when it is not a URI, 502 when
    /// it is another server's or outside the prefix, 403 when it climbs above the root.
    fn uri_to_path(&self, req: &Request, uri: &str) -> Result<DavPath, u16> {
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

    fn content_type(&self, path: &DavPath) -> String {
        path.name()
            .rsplit_once('.')
            .and_then(|(_, ext)| self.mime.get(&ext.to_ascii_lowercase()))
            .unwrap_or("application/octet-stream")
            .to_owned()
    }

    fn href(&self, path: &DavPath, collection: bool) -> String {
        path.href(&self.prefix, collection)
    }

    fn version_href(&self, path: &DavPath, n: u32) -> String {
        format!("{}?version={n}", self.href(path, false))
    }

    // --- GET, HEAD ---------------------------------------------------------------------------

    fn get(&self, call: &Call<'_>) -> Response {
        let path = &call.path;
        tri!(self.need(call, path, Privilege::Read));
        if let Some(n) = call.version {
            return self.version_get(call, n);
        }
        let meta = match self.meta(path) {
            Ok(Some(m)) => m,
            Ok(None) => return status(404),
            Err(c) => return status(c),
        };
        if meta.is_dir {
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
    fn send_content(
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
                    let mut r = match content {
                        Content::Bytes(b) => Response::with_body(200, ctype, b.to_vec()),
                        Content::File { file, len } => {
                            Response::from_file(200, ctype, FileBody::new(Arc::new(file), 0, len))
                        }
                    };
                    r.headers.set("etag", etag);
                    return r;
                }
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
        };
        resp.headers.set("etag", etag);
        resp.headers.set("accept-ranges", "bytes");
        resp
    }

    fn listing(&self, call: &Call<'_>) -> Response {
        let path = &call.path;
        let mut names = match self.fs.read_dir(path) {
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
        for n in names {
            let Some(child) = path.join(&n) else { continue };
            if !self.can_read(call, &child) {
                continue;
            }
            let dir = self.fs.metadata(&child).is_ok_and(|m| m.is_dir);
            let _ = write!(
                s,
                "<li><a href=\"{}\">{}{}</a></li>",
                escape(&self.href(&child, dir)),
                escape(&n),
                if dir { "/" } else { "" }
            );
        }
        s.push_str("</ul></body></html>\n");
        Response::with_body(200, "text/html; charset=utf-8", s.into_bytes())
    }

    // --- PUT ---------------------------------------------------------------------------------

    /// Everything a `PUT` checks before it takes the body: whether the resource existed.
    pub(crate) fn put_prepare(&self, call: &Call<'_>) -> Result<bool, Refusal> {
        let path = &call.path;
        if call.req.headers.get("content-range").is_some() {
            return Err(Box::new(status(400)));
        }
        let existing = self.meta(path).map_err(refuse)?;
        if existing.as_ref().is_some_and(|m| m.is_dir) {
            return Err(Box::new(status(405).header("allow", ALLOW)));
        }
        self.parent_ok(path).map_err(refuse)?;
        if existing.is_some() {
            self.need(call, path, Privilege::WriteContent)?;
        } else {
            self.need_parent(call, path, Privilege::Bind)?;
        }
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
                .get(path)
                .is_some_and(|h| h.checked_out.is_none())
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
        if self
            .versions
            .get(path)
            .is_some_and(|h| h.checked_out.is_none())
        {
            // A checked-in file written to: a new version (auto-versioning).
            if let Ok(c) = self.fs.read(path) {
                let _ = self.versions.add(path, c, call.user.as_deref(), None);
            }
        }
        let mut r = status(if existed { 204 } else { 201 });
        if let Ok(m) = self.fs.metadata(path) {
            r.headers.set("etag", m.etag());
        }
        r
    }

    fn put(&self, call: &Call<'_>) -> Response {
        let existed = tri!(self.put_prepare(call));
        if self.max_put.is_some_and(|m| call.req.body.len() as u64 > m) {
            return status(413);
        }
        if let Err(e) = self.fs.write(&call.path, &call.req.body) {
            return status(io_status(&e));
        }
        self.put_finish(call, existed)
    }

    // --- DELETE ------------------------------------------------------------------------------

    /// Deletes `path` and all below it, members first; a member that fails is reported in
    /// `failed` and keeps its ancestors. Returns whether `path` is gone.
    fn delete_tree(&self, path: &DavPath, dir: bool, failed: &mut Vec<(DavPath, u16)>) -> bool {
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

    fn delete(&self, call: &Call<'_>) -> Response {
        let path = &call.path;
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
        if path.is_root() {
            return status(403);
        }
        tri!(self.need_parent(call, path, Privilege::Unbind));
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

    fn mkcol(&self, call: &Call<'_>) -> Response {
        let path = &call.path;
        if !call.req.body.is_empty() {
            return status(415);
        }
        match self.meta(path) {
            Ok(Some(_)) => return status(405).header("allow", ALLOW),
            Ok(None) => {}
            Err(c) => return status(c),
        }
        if let Err(c) = self.parent_ok(path) {
            return status(c);
        }
        tri!(self.need_parent(call, path, Privilege::Bind));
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
    /// go to `failed`.
    fn copy_tree(
        &self,
        call: &Call<'_>,
        from: &DavPath,
        to: &DavPath,
        dir: bool,
        deep: bool,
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
            match self.fs.metadata(&a) {
                Ok(m) => self.copy_tree(call, &a, &b, m.is_dir, true, failed),
                Err(e) => failed.push((b, io_status(&e))),
            }
        }
    }

    fn copy_move(&self, call: &Call<'_>, moving: bool) -> Response {
        let src = &call.path;
        let req = call.req;
        let Some(dest) = req.headers.get("destination") else {
            return status(400);
        };
        let dest = match self.uri_to_path(req, dest) {
            Ok(d) => d,
            Err(c) => return status(c),
        };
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
        } else {
            tri!(self.need(call, src, Privilege::Read));
        }
        tri!(self.need_parent(call, &dest, Privilege::Bind));
        if dest_meta.is_some() {
            tri!(self.need_parent(call, &dest, Privilege::Unbind));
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
                    self.copy_tree(call, src, &dest, meta.is_dir, true, &mut failed);
                    if failed.is_empty() {
                        self.acls.move_tree(src, &dest);
                        self.versions.move_tree(src, &dest);
                        self.delete_tree(src, meta.is_dir, &mut failed);
                    }
                }
                Err(e) => return status(io_status(&e)),
            }
        } else {
            self.copy_tree(call, src, &dest, meta.is_dir, deep, &mut failed);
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

    fn parse_find(body: &[u8]) -> Option<Find> {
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

    fn propfind(&self, call: &Call<'_>) -> Response {
        let path = &call.path;
        let depth = match call.req.headers.get("depth").map(str::trim) {
            Some("0") => Depth::Zero,
            Some("1") => Depth::One,
            None => Depth::Infinity,
            Some(d) if d.eq_ignore_ascii_case("infinity") => Depth::Infinity,
            Some(_) => return status(400),
        };
        if matches!(depth, Depth::Infinity) && !self.infinite_depth {
            return dav_error(403, "<D:propfind-finite-depth/>");
        }
        let Some(find) = Self::parse_find(&call.req.body) else {
            return status(400);
        };
        tri!(self.need(call, path, Privilege::Read));
        if let Some(n) = call.version {
            return self.version_propfind(call, n, &find);
        }
        let meta = match self.meta(path) {
            Ok(Some(m)) => m,
            Ok(None) => return status(404),
            Err(c) => return status(c),
        };
        let mut found = vec![(path.clone(), meta)];
        let max = match depth {
            Depth::Zero => 0,
            Depth::One => 1,
            Depth::Infinity => usize::MAX,
        };
        if found[0].1.is_dir {
            self.walk(path, max, &mut found);
        }
        let now = Instant::now();
        let mut s = xml_head();
        s.push_str("<D:multistatus xmlns:D=\"DAV:\">");
        for (p, m) in &found {
            if self.can_read(call, p) {
                self.write_response(&mut s, call, p, m, &find, now);
            } else {
                let _ = write!(
                    s,
                    "<D:response><D:href>{}</D:href><D:status>{}</D:status></D:response>",
                    escape(&self.href(p, m.is_dir)),
                    status_line(403)
                );
            }
        }
        s.push_str("</D:multistatus>");
        xml_response(207, s)
    }

    /// Adds the members below `path`, `depth` levels down, to `out` (members whose metadata
    /// cannot be read are left out).
    fn walk(&self, path: &DavPath, depth: usize, out: &mut Vec<(DavPath, Metadata)>) {
        if depth == 0 {
            return;
        }
        let Ok(mut names) = self.fs.read_dir(path) else {
            return;
        };
        names.sort();
        for n in names {
            let Some(child) = path.join(&n) else { continue };
            let Ok(m) = self.fs.metadata(&child) else {
                continue;
            };
            let dir = m.is_dir;
            out.push((child.clone(), m));
            if dir {
                self.walk(&child, depth - 1, out);
            }
        }
    }

    /// A scalar live property as plain text (for SEARCH and the XML of those properties).
    fn live_text(&self, local: &str, path: &DavPath, m: &Metadata) -> Option<String> {
        match local {
            "creationdate" => m.created.and_then(rfc3339),
            "getlastmodified" => m.modified.and_then(unix_secs).map(format_http_date),
            "getcontentlength" if !m.is_dir => Some(m.len.to_string()),
            "getcontenttype" if !m.is_dir => Some(self.content_type(path)),
            "getetag" if !m.is_dir => Some(m.etag()),
            _ => None,
        }
    }

    fn hrefs(&self, paths: impl IntoIterator<Item = String>) -> String {
        let mut s = String::new();
        for h in paths {
            let _ = write!(s, "<D:href>{}</D:href>", escape(&h));
        }
        s
    }

    fn live_value(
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
            "checked-in" | "checked-out" | "auto-version" | "version-history" => {
                let Some(h) = self.versions.get(path) else {
                    return Live::Absent;
                };
                match local {
                    "checked-in" if h.checked_out.is_none() => {
                        v(self.hrefs([self.version_href(path, h.latest())]))
                    }
                    "checked-out" => match h.checked_out {
                        Some(n) => v(self.hrefs([self.version_href(path, n)])),
                        None => Live::Absent,
                    },
                    "auto-version" if self.auto_version => v("<D:checkout-checkin/>".to_owned()),
                    _ => Live::Absent,
                }
            }
            "supported-report-set" => {
                if self.versions.get(path).is_some() {
                    v("<D:supported-report><D:report><D:version-tree/></D:report></D:supported-report>".to_owned())
                } else {
                    v(String::new())
                }
            }
            "supported-query-grammar-set" if m.is_dir => v(search::GRAMMARS.to_owned()),
            _ => Live::Absent,
        }
    }

    fn write_activelock(&self, s: &mut String, l: &Lock, now: Instant) {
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
    fn write_response(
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

    fn proppatch(&self, call: &Call<'_>) -> Response {
        let path = &call.path;
        let meta = match self.meta(path) {
            Ok(Some(m)) => m,
            Ok(None) => return status(404),
            Err(c) => return status(c),
        };
        tri!(self.need(call, path, Privilege::WriteProperties));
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
        if ops.is_empty() {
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
        if !fails {
            self.props.patch(path, ops);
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

    fn lock_body(&self, lock: &Lock) -> String {
        let mut s = xml_head();
        s.push_str("<D:prop xmlns:D=\"DAV:\"><D:lockdiscovery>");
        self.write_activelock(&mut s, lock, Instant::now());
        s.push_str("</D:lockdiscovery></D:prop>");
        s
    }

    fn lock(&self, call: &Call<'_>) -> Response {
        let (req, path) = (call.req, &call.path);
        let timeout = parse_timeout(
            req.headers.get("timeout"),
            self.default_timeout,
            self.max_timeout,
        );
        if req.body.iter().all(u8::is_ascii_whitespace) {
            // A refresh: the lock's token comes in the `If` header.
            for t in &call.tokens {
                if let Some(l) = self.locks.refresh(t, path, Some(timeout)) {
                    return xml_response(200, self.lock_body(&l));
                }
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
        let existing = match self.meta(path) {
            Ok(m) => m,
            Err(c) => return status(c),
        };
        if existing.is_none() {
            if let Err(c) = self.parent_ok(path) {
                return status(c);
            }
            tri!(self.need_parent(call, path, Privilege::Bind));
            if let Err(root) = self.locks.check_member(path, &call.tokens) {
                return self.locked(&root);
            }
        } else {
            tri!(self.need(call, path, Privilege::WriteContent));
        }
        let lock = match self.locks.lock(NewLock {
            root: path.clone(),
            deep,
            exclusive,
            owner,
            timeout: Some(timeout),
        }) {
            Ok(l) => l,
            Err(other) => {
                let collection = self.fs.metadata(&other.root).is_ok_and(|m| m.is_dir);
                return dav_error(
                    423,
                    &format!(
                        "<D:no-conflicting-lock><D:href>{}</D:href></D:no-conflicting-lock>",
                        escape(&self.href(&other.root, collection))
                    ),
                );
            }
        };
        if existing.is_none() {
            // Locking an unmapped URL makes an empty resource there (RFC 4918 section 7.3).
            if let Err(e) = self.fs.write(path, b"") {
                self.locks.unlock(&lock.token, path);
                return status(io_status(&e));
            }
            self.set_owner(call, path);
        }
        let code = if existing.is_some() { 200 } else { 201 };
        xml_response(code, self.lock_body(&lock)).header("lock-token", format!("<{}>", lock.token))
    }

    fn unlock(&self, call: &Call<'_>) -> Response {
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
        if self.locks.unlock(token, &call.path) {
            status(204)
        } else {
            dav_error(409, "<D:lock-token-matches-request-uri/>")
        }
    }

    // --- ACL ---------------------------------------------------------------------------------

    fn acl(&self, call: &Call<'_>) -> Response {
        let path = &call.path;
        match self.meta(path) {
            Ok(Some(_)) => {}
            Ok(None) => return status(404),
            Err(c) => return status(c),
        }
        tri!(self.need(call, path, Privilege::WriteAcl));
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
                .and_then(|p| acl::parse_principal(p, &self.principals))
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
        // Protected ACEs set on the resource must come back unchanged.
        if let Some(own) = self.acls.own(path) {
            for p in own.iter().filter(|a| a.protected) {
                if !aces.contains(p) {
                    return dav_error(403, "<D:no-protected-ace-conflict/>");
                }
            }
        }
        if aces.iter().any(|a| a.protected)
            && !self
                .acls
                .own(path)
                .is_some_and(|own| aces.iter().filter(|a| a.protected).all(|a| own.contains(a)))
        {
            return dav_error(403, "<D:no-protected-ace-conflict/>");
        }
        self.acls.set(path, aces);
        status(200)
    }

    // --- SEARCH ------------------------------------------------------------------------------

    fn search(&self, call: &Call<'_>) -> Response {
        let Ok(root) = xml::parse(&call.req.body) else {
            return status(400);
        };
        let Some(q) = search::parse(&root) else {
            return dav_error(422, "<D:search-grammar-supported/>");
        };
        let find = match &q.select {
            Select::AllProp => Find::AllProp,
            Select::Prop(n) => Find::Prop(n.clone()),
        };
        let mut hits: Vec<(DavPath, Metadata)> = Vec::new();
        let mut missing: Vec<String> = Vec::new();
        for sc in &q.scopes {
            let base = if sc.href.starts_with('/') || sc.href.contains("://") {
                self.uri_to_path(call.req, &sc.href)
            } else {
                let mut b = self.href(&call.path, true);
                b.push_str(&sc.href);
                self.uri_to_path(call.req, &b)
            };
            let Ok(base) = base else {
                return dav_error(400, "<D:scope-in-range/>");
            };
            let Ok(Some(m)) = self.meta(&base) else {
                missing.push(sc.href.clone());
                continue;
            };
            let mut found = vec![(base.clone(), m)];
            if found[0].1.is_dir {
                self.walk(&base, sc.depth.unwrap_or(usize::MAX), &mut found);
            }
            for (p, m) in found {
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
        s.push_str("</D:multistatus>");
        xml_response(207, s)
    }

    // --- Versioning --------------------------------------------------------------------------

    fn history(&self, path: &DavPath) -> Result<History, Refusal> {
        self.versions
            .get(path)
            .ok_or_else(|| Box::new(dav_error(409, "<D:must-be-version-controlled-resource/>")))
    }

    fn version_get(&self, call: &Call<'_>, n: u32) -> Response {
        let h = tri!(self.history(&call.path));
        let Some(v) = h.get(n) else {
            return status(404);
        };
        let content = match self.versions.read(h.id, n) {
            Ok(c) => c,
            Err(e) => return status(io_status(&e)),
        };
        let etag = format!("\"v{:x}-{n}\"", h.id);
        let mut r = self.send_content(call.req, content, &self.content_type(&call.path), &etag);
        if let Some(m) = unix_secs(v.created) {
            r.headers.set("last-modified", format_http_date(m));
        }
        r
    }

    fn version_propfind(&self, call: &Call<'_>, n: u32, find: &Find) -> Response {
        let path = &call.path;
        let h = tri!(self.history(path));
        let Some(v) = h.get(n) else {
            return status(404);
        };
        let mut s = xml_head();
        s.push_str("<D:multistatus xmlns:D=\"DAV:\">");
        self.write_version(&mut s, path, &h, n, find);
        let _ = v;
        s.push_str("</D:multistatus>");
        xml_response(207, s)
    }

    /// One `DAV:response` for version `n` of `path`.
    fn write_version(&self, s: &mut String, path: &DavPath, h: &History, n: u32, find: &Find) {
        let Some(v) = h.get(n) else { return };
        let value = |local: &str| -> Option<String> {
            match local {
                "version-name" => Some(n.to_string()),
                "creator-displayname" => {
                    Some(escape(v.creator.as_deref().unwrap_or("")).into_owned())
                }
                "comment" => Some(escape(v.comment.as_deref().unwrap_or("")).into_owned()),
                "getcontentlength" => Some(v.len.to_string()),
                "getlastmodified" => unix_secs(v.created).map(format_http_date),
                "creationdate" => rfc3339(v.created),
                "getcontenttype" => Some(escape(&self.content_type(path)).into_owned()),
                "getetag" => Some(escape(&format!("\"v{:x}-{n}\"", h.id)).into_owned()),
                "resourcetype" => Some(String::new()),
                "predecessor-set" => Some(if n > 1 {
                    self.hrefs([self.version_href(path, n - 1)])
                } else {
                    String::new()
                }),
                "successor-set" => Some(if h.get(n + 1).is_some() {
                    self.hrefs([self.version_href(path, n + 1)])
                } else {
                    String::new()
                }),
                "checkout-set" => Some(if h.checked_out == Some(n) {
                    self.hrefs([self.href(path, false)])
                } else {
                    String::new()
                }),
                _ => None,
            }
        };
        const ALL: [&str; 12] = [
            "version-name",
            "creator-displayname",
            "comment",
            "getcontentlength",
            "getlastmodified",
            "creationdate",
            "getcontenttype",
            "getetag",
            "resourcetype",
            "predecessor-set",
            "successor-set",
            "checkout-set",
        ];
        let mut ok = String::new();
        let mut missing = String::new();
        let names: Vec<Name> = match find {
            Find::Prop(p) => p.clone(),
            _ => ALL.iter().map(|l| Name::new(DAV, *l)).collect(),
        };
        for name in names {
            let val = if name.ns == DAV {
                value(&name.local)
            } else {
                None
            };
            match val {
                Some(x) if matches!(find, Find::PropName) || x.is_empty() => {
                    let _ = write!(ok, "<D:{}/>", name.local);
                }
                Some(x) => {
                    let _ = write!(ok, "<D:{0}>{x}</D:{0}>", name.local);
                }
                None if name.ns == DAV => {
                    let _ = write!(missing, "<D:{}/>", name.local);
                }
                None => xml::write_element(&mut missing, &Element::new(name), ""),
            }
        }
        let _ = write!(
            s,
            "<D:response><D:href>{}</D:href>",
            escape(&self.version_href(path, n))
        );
        for (props, code) in [(ok, 200), (missing, 404)] {
            if !props.is_empty() {
                let _ = write!(
                    s,
                    "<D:propstat><D:prop>{props}</D:prop><D:status>{}</D:status></D:propstat>",
                    status_line(code)
                );
            }
        }
        s.push_str("</D:response>");
    }

    fn report(&self, call: &Call<'_>) -> Response {
        let path = &call.path;
        tri!(self.need(call, path, Privilege::Read));
        let Ok(root) = xml::parse(&call.req.body) else {
            return status(400);
        };
        if !root.is(DAV, "version-tree") {
            return dav_error(403, "<D:supported-report/>");
        }
        let Some(h) = self.versions.get(path) else {
            return dav_error(403, "<D:supported-report/>");
        };
        let find = match root.child(DAV, "prop") {
            Some(p) => Find::Prop(p.elements().map(|e| e.name.clone()).collect()),
            None => Find::AllProp,
        };
        let mut s = xml_head();
        s.push_str("<D:multistatus xmlns:D=\"DAV:\">");
        for v in &h.versions {
            self.write_version(&mut s, path, &h, v.n, &find);
        }
        s.push_str("</D:multistatus>");
        xml_response(207, s)
    }

    fn version_checks(&self, call: &Call<'_>) -> Result<Metadata, Refusal> {
        let meta = match self.meta(&call.path) {
            Ok(Some(m)) => m,
            Ok(None) => return Err(Box::new(status(404))),
            Err(c) => return Err(Box::new(status(c))),
        };
        self.need(call, &call.path, Privilege::WriteContent)?;
        if let Err(root) = self.locks.check(&call.path, false, &call.tokens) {
            return Err(Box::new(self.locked(&root)));
        }
        Ok(meta)
    }

    fn version_control(&self, call: &Call<'_>) -> Response {
        let meta = tri!(self.version_checks(call));
        if meta.is_dir {
            return dav_error(403, "<D:cannot-version-collection/>");
        }
        if self.versions.get(&call.path).is_some() {
            return status(200);
        }
        let content = match self.fs.read(&call.path) {
            Ok(c) => c,
            Err(e) => return status(io_status(&e)),
        };
        match self
            .versions
            .start(&call.path, content, call.user.as_deref())
        {
            Ok(_) => status(200),
            Err(e) => status(io_status(&e)),
        }
    }

    fn checkout(&self, call: &Call<'_>) -> Response {
        tri!(self.version_checks(call));
        let h = tri!(self.history(&call.path));
        if h.checked_out.is_some() {
            return dav_error(409, "<D:must-be-checked-in/>");
        }
        self.versions.set_checked_out(&call.path, Some(h.latest()));
        status(200)
    }

    fn checkin(&self, call: &Call<'_>) -> Response {
        tri!(self.version_checks(call));
        let h = tri!(self.history(&call.path));
        if h.checked_out.is_none() {
            return dav_error(409, "<D:must-be-checked-out/>");
        }
        let content = match self.fs.read(&call.path) {
            Ok(c) => c,
            Err(e) => return status(io_status(&e)),
        };
        // A `DAV:comment` set on the file goes with the version.
        let comment_name = Name::new(DAV, "comment");
        let comment = self
            .props
            .get(&call.path)
            .into_iter()
            .find(|e| e.name == comment_name)
            .map(|e| e.text_deep());
        match self
            .versions
            .add(&call.path, content, call.user.as_deref(), comment.clone())
        {
            Ok(n) => {
                if comment.is_some() {
                    self.props
                        .patch(&call.path, vec![Patch::Remove(comment_name)]);
                }
                status(201).header("location", self.version_href(&call.path, n))
            }
            Err(e) => status(io_status(&e)),
        }
    }

    fn uncheckout(&self, call: &Call<'_>) -> Response {
        tri!(self.version_checks(call));
        let h = tri!(self.history(&call.path));
        let Some(base) = h.checked_out else {
            return dav_error(409, "<D:must-be-checked-out/>");
        };
        let content = match self.versions.read(h.id, base) {
            Ok(c) => c,
            Err(e) => return status(io_status(&e)),
        };
        let data = match content {
            Content::Bytes(b) => b.to_vec(),
            Content::File { mut file, .. } => {
                let mut v = Vec::new();
                if let Err(e) = io::Read::read_to_end(&mut file, &mut v) {
                    return status(io_status(&e));
                }
                v
            }
        };
        if let Err(e) = self.fs.write(&call.path, &data) {
            return status(io_status(&e));
        }
        self.versions.set_checked_out(&call.path, None);
        status(200)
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

fn options() -> Response {
    status(200)
        .header("dav", "1, 2, access-control, version-control")
        .header("allow", ALLOW)
        .header("dasl", "<DAV:basicsearch>")
        .header("ms-author-via", "DAV")
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
