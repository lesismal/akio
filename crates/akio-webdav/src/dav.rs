//! The server: [`WebDav`], an [`akio_http::Service`] answering RFC 4918's methods.

use std::fmt::Write as _;
use std::io;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use akio_http::files::MimeTypes;
use akio_http::message::{format_http_date, reason};
use akio_http::{Context, FileBody, Request, Response, Service, parse_http_date};

use crate::fs::{Content, FileSystem, Metadata};
use crate::lock::{Cond, Lock, LockManager, NewLock, parse_if, parse_timeout};
use crate::path::{DavPath, PathError, normalize_prefix, uri_path};
use crate::props::{Patch, PropStore};
use crate::xml::{self, DAV, Element, Name, escape};

const ALLOW: &str =
    "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, COPY, MOVE, PROPFIND, PROPPATCH, LOCK, UNLOCK";

/// The live properties this server computes; `PROPPATCH` may not change them.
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

/// A WebDAV server (RFC 4918, classes 1 and 2) over a [`FileSystem`].
///
/// It is an [`akio_http::Service`]: serve it alone (`akio_http::serve(dav)`) or under a
/// router (`Router::new().fallback(dav)`, with [`prefix`](WebDav::prefix) set to where it is
/// mounted). Each request runs on the engine's logical pool, since the file system may block;
/// [`handle`](WebDav::handle) answers a request on the calling thread.
///
/// Request bodies are buffered, so `HttpConfig::max_body_bytes` bounds the size of a `PUT`.
/// Locks and dead properties are kept in memory for the life of the value (and its clones).
#[derive(Clone)]
pub struct WebDav {
    inner: Arc<Inner>,
}

struct Inner {
    fs: Arc<dyn FileSystem>,
    prefix: String,
    locks: LockManager,
    props: PropStore,
    mime: Arc<MimeTypes>,
    default_timeout: Duration,
    max_timeout: Duration,
    infinite_depth: bool,
    /// Changes take it exclusively, reads shared: a request's checks and its changes are one
    /// step as other requests see them.
    tree: RwLock<()>,
}

impl std::fmt::Debug for WebDav {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebDav")
            .field("prefix", &self.inner.prefix)
            .field("default_timeout", &self.inner.default_timeout)
            .field("max_timeout", &self.inner.max_timeout)
            .field("infinite_depth", &self.inner.infinite_depth)
            .finish_non_exhaustive()
    }
}

impl WebDav {
    /// Serves `fs` at the root of the URL space.
    pub fn new(fs: impl FileSystem) -> WebDav {
        WebDav {
            inner: Arc::new(Inner {
                fs: Arc::new(fs),
                prefix: String::new(),
                locks: LockManager::default(),
                props: PropStore::default(),
                mime: Arc::new(MimeTypes::builtin()),
                default_timeout: Duration::from_secs(3600),
                max_timeout: Duration::from_secs(86400),
                infinite_depth: true,
                tree: RwLock::new(()),
            }),
        }
    }

    fn with(mut self, f: impl FnOnce(&mut Inner)) -> WebDav {
        match Arc::get_mut(&mut self.inner) {
            Some(inner) => f(inner),
            None => {
                // Configured after cloning: settings apply to this value only, with fresh
                // locks and properties.
                let o = &self.inner;
                let mut inner = Inner {
                    fs: o.fs.clone(),
                    prefix: o.prefix.clone(),
                    locks: LockManager::default(),
                    props: PropStore::default(),
                    mime: o.mime.clone(),
                    default_timeout: o.default_timeout,
                    max_timeout: o.max_timeout,
                    infinite_depth: o.infinite_depth,
                    tree: RwLock::new(()),
                };
                f(&mut inner);
                self.inner = Arc::new(inner);
            }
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

    /// Answers `req` on the calling thread (which the file system may block).
    pub fn handle(&self, req: &Request) -> Response {
        self.inner.handle(req)
    }
}

impl Service for WebDav {
    fn call(&self, ctx: &mut Context) {
        let inner = self.inner.clone();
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

    fn streams_bodies(&self) -> bool {
        false
    }
}

// ---------------------------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------------------------

fn status(code: u16) -> Response {
    Response::new(code)
}

fn xml_response(code: u16, body: String) -> Response {
    Response::with_body(code, "application/xml; charset=utf-8", body.into_bytes())
}

fn xml_head() -> String {
    "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n".to_owned()
}

/// A `DAV:error` body holding `inner` (precondition elements).
fn dav_error(code: u16, inner: &str) -> Response {
    let mut s = xml_head();
    let _ = write!(s, "<D:error xmlns:D=\"DAV:\">{inner}</D:error>");
    xml_response(code, s)
}

fn status_line(code: u16) -> String {
    format!("HTTP/1.1 {code} {}", reason(code))
}

fn io_status(e: &io::Error) -> u16 {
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

/// A single `bytes=` range of a `len`-byte body: `Ok(None)` for none (or one this server
/// does not split, several ranges), `Err` for one that cannot be satisfied.
fn byte_range(h: &str, len: u64) -> Result<Option<(u64, u64)>, ()> {
    let Some(spec) = h.trim().strip_prefix("bytes=") else {
        return Ok(None);
    };
    if spec.contains(',') {
        return Ok(None);
    }
    let Some((a, b)) = spec.trim().split_once('-') else {
        return Ok(None);
    };
    let (a, b) = (a.trim(), b.trim());
    let (start, end) = if a.is_empty() {
        let n: u64 = b.parse().map_err(drop)?;
        if n == 0 {
            return Err(());
        }
        (len.saturating_sub(n), len.saturating_sub(1))
    } else {
        let s: u64 = a.parse().map_err(drop)?;
        let e = if b.is_empty() {
            len.saturating_sub(1)
        } else {
            b.parse::<u64>().map_err(drop)?.min(len.saturating_sub(1))
        };
        (s, e)
    };
    if len == 0 || start >= len || start > end {
        return Err(());
    }
    Ok(Some((start, end - start + 1)))
}

// ---------------------------------------------------------------------------------------------
// The methods
// ---------------------------------------------------------------------------------------------

enum Depth {
    Zero,
    One,
    Infinity,
}

enum Find {
    AllProp,
    PropName,
    Prop(Vec<Name>),
}

impl Inner {
    fn handle(&self, req: &Request) -> Response {
        let method = req.method.as_str();
        if method == "OPTIONS" && req.path() == "*" {
            return options();
        }
        let path = match DavPath::parse(req.path(), &self.prefix) {
            Ok(p) => p,
            Err(PathError::OutsidePrefix) => return status(404),
            Err(PathError::Traversal) => return status(403),
            Err(_) => return status(400),
        };
        let changes = matches!(
            method,
            "PUT" | "DELETE" | "MKCOL" | "COPY" | "MOVE" | "PROPPATCH" | "LOCK" | "UNLOCK"
        );
        let _guard = if changes {
            (
                None,
                Some(
                    self.tree
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                ),
            )
        } else {
            (
                Some(
                    self.tree
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                ),
                None,
            )
        };
        let tokens = match req.headers.get("if") {
            None => Vec::new(),
            Some(h) => match self.eval_if(req, h, &path) {
                Ok(t) => t,
                Err(c) => return status(c),
            },
        };
        match method {
            "OPTIONS" => options(),
            "GET" | "HEAD" => self.get(req, &path),
            "PUT" => self.put(req, &path, &tokens),
            "DELETE" => self.delete(req, &path, &tokens),
            "MKCOL" => self.mkcol(req, &path, &tokens),
            "COPY" => self.copy_move(req, &path, &tokens, false),
            "MOVE" => self.copy_move(req, &path, &tokens, true),
            "PROPFIND" => self.propfind(req, &path),
            "PROPPATCH" => self.proppatch(req, &path, &tokens),
            "LOCK" => self.lock(req, &path, &tokens),
            "UNLOCK" => self.unlock(req, &path),
            _ => status(405).header("allow", ALLOW),
        }
    }

    fn meta(&self, path: &DavPath) -> Result<Option<Metadata>, u16> {
        match self.fs.metadata(path) {
            Ok(m) => Ok(Some(m)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_status(&e)),
        }
    }

    fn locked(&self, root: &DavPath) -> Response {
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
    fn parent_ok(&self, path: &DavPath) -> Result<(), u16> {
        let Some(parent) = path.parent() else {
            return Err(409);
        };
        match self.meta(&parent)? {
            Some(m) if m.is_dir => Ok(()),
            _ => Err(409),
        }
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

    // --- GET, HEAD ---------------------------------------------------------------------------

    fn get(&self, req: &Request, path: &DavPath) -> Response {
        let meta = match self.meta(path) {
            Ok(Some(m)) => m,
            Ok(None) => return status(404),
            Err(c) => return status(c),
        };
        if meta.is_dir {
            return self.listing(path);
        }
        if let Some(r) = preconditions(req, Some(&meta), true) {
            return r;
        }
        let etag = meta.etag();
        let content = match self.fs.read(path) {
            Ok(c) => c,
            Err(e) => return status(io_status(&e)),
        };
        let len = match &content {
            Content::Bytes(b) => b.len() as u64,
            Content::File { len, .. } => *len,
        };
        let ctype = self.content_type(path);
        let mut range = None;
        let range_hdr = req.headers.get("range").filter(|_| {
            req.headers
                .get("if-range")
                .is_none_or(|ir| ir.trim() == etag)
        });
        if let Some(h) = range_hdr {
            match byte_range(h, len) {
                Ok(r) => range = r,
                Err(()) => {
                    return status(416).header("content-range", format!("bytes */{len}"));
                }
            }
        }
        let (code, off, n) = match range {
            Some((off, n)) => (206, off, n),
            None => (200, 0, len),
        };
        let mut resp = match content {
            Content::Bytes(b) => {
                let (start, end) = (off as usize, (off + n) as usize);
                Response::with_body(code, &ctype, b[start..end].to_vec())
            }
            Content::File { file, .. } => {
                Response::from_file(code, &ctype, FileBody::new(Arc::new(file), off, n))
            }
        };
        if code == 206 {
            resp.headers.set(
                "content-range",
                format!("bytes {off}-{}/{len}", off + n - 1),
            );
        }
        resp.headers.set("etag", &etag);
        resp.headers.set("accept-ranges", "bytes");
        if let Some(m) = meta.modified.and_then(unix_secs) {
            resp.headers.set("last-modified", format_http_date(m));
        }
        resp
    }

    fn listing(&self, path: &DavPath) -> Response {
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
                escape(&parent.href(&self.prefix, true))
            );
        }
        for n in names {
            let Some(child) = path.join(&n) else { continue };
            let dir = self.fs.metadata(&child).is_ok_and(|m| m.is_dir);
            let _ = write!(
                s,
                "<li><a href=\"{}\">{}{}</a></li>",
                escape(&child.href(&self.prefix, dir)),
                escape(&n),
                if dir { "/" } else { "" }
            );
        }
        s.push_str("</ul></body></html>\n");
        Response::with_body(200, "text/html; charset=utf-8", s.into_bytes())
    }

    // --- PUT ---------------------------------------------------------------------------------

    fn put(&self, req: &Request, path: &DavPath, tokens: &[String]) -> Response {
        if req.headers.get("content-range").is_some() {
            return status(400);
        }
        let existing = match self.meta(path) {
            Ok(m) => m,
            Err(c) => return status(c),
        };
        if existing.as_ref().is_some_and(|m| m.is_dir) {
            return status(405).header("allow", ALLOW);
        }
        if let Err(c) = self.parent_ok(path) {
            return status(c);
        }
        if let Some(r) = preconditions(req, existing.as_ref(), false) {
            return r;
        }
        if let Err(root) = self.locks.check(path, false, tokens) {
            return self.locked(&root);
        }
        if existing.is_none() {
            if let Err(root) = self.locks.check_member(path, tokens) {
                return self.locked(&root);
            }
        }
        if let Err(e) = self.fs.write(path, &req.body) {
            return status(io_status(&e));
        }
        let mut r = status(if existing.is_some() { 204 } else { 201 });
        if let Ok(m) = self.fs.metadata(path) {
            r.headers.set("etag", m.etag());
        }
        r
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
                true
            }
            Err(e) => {
                failed.push((path.clone(), io_status(&e)));
                false
            }
        }
    }

    fn delete(&self, req: &Request, path: &DavPath, tokens: &[String]) -> Response {
        let meta = match self.meta(path) {
            Ok(Some(m)) => m,
            Ok(None) => return status(404),
            Err(c) => return status(c),
        };
        if meta.is_dir
            && req
                .headers
                .get("depth")
                .is_some_and(|d| !d.trim().eq_ignore_ascii_case("infinity"))
        {
            return status(400);
        }
        if path.is_root() {
            return status(403);
        }
        if let Some(r) = preconditions(req, Some(&meta), false) {
            return r;
        }
        if let Err(root) = self
            .locks
            .check(path, true, tokens)
            .and_then(|()| self.locks.check_member(path, tokens))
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

    fn mkcol(&self, req: &Request, path: &DavPath, tokens: &[String]) -> Response {
        if !req.body.is_empty() {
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
        if let Err(root) = self
            .locks
            .check(path, false, tokens)
            .and_then(|()| self.locks.check_member(path, tokens))
        {
            return self.locked(&root);
        }
        match self.fs.create_dir(path) {
            Ok(()) => status(201),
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
                Ok(m) => self.copy_tree(&a, &b, m.is_dir, true, failed),
                Err(e) => failed.push((b, io_status(&e))),
            }
        }
    }

    fn copy_move(&self, req: &Request, src: &DavPath, tokens: &[String], moving: bool) -> Response {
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
        let mut checks = Vec::new();
        if moving {
            checks.push(self.locks.check(src, true, tokens));
            checks.push(self.locks.check_member(src, tokens));
        }
        checks.push(self.locks.check(&dest, dest_meta.is_some(), tokens));
        checks.push(self.locks.check_member(&dest, tokens));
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
                    self.locks.remove_tree(src);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::Unsupported | io::ErrorKind::CrossesDevices
                    ) =>
                {
                    self.copy_tree(src, &dest, meta.is_dir, true, &mut failed);
                    if failed.is_empty() {
                        self.delete_tree(src, meta.is_dir, &mut failed);
                    }
                }
                Err(e) => return status(io_status(&e)),
            }
        } else {
            self.copy_tree(src, &dest, meta.is_dir, deep, &mut failed);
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

    fn propfind(&self, req: &Request, path: &DavPath) -> Response {
        let depth = match req.headers.get("depth").map(str::trim) {
            Some("0") => Depth::Zero,
            Some("1") => Depth::One,
            None => Depth::Infinity,
            Some(d) if d.eq_ignore_ascii_case("infinity") => Depth::Infinity,
            Some(_) => return status(400),
        };
        if matches!(depth, Depth::Infinity) && !self.infinite_depth {
            return dav_error(403, "<D:propfind-finite-depth/>");
        }
        let find = if req.body.iter().all(u8::is_ascii_whitespace) {
            Find::AllProp
        } else {
            let Ok(root) = xml::parse(&req.body) else {
                return status(400);
            };
            if !root.is(DAV, "propfind") {
                return status(400);
            }
            if root.child(DAV, "propname").is_some() {
                Find::PropName
            } else if root.child(DAV, "allprop").is_some() {
                Find::AllProp
            } else if let Some(p) = root.child(DAV, "prop") {
                Find::Prop(p.elements().map(|e| e.name.clone()).collect())
            } else {
                return status(400);
            }
        };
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
            self.write_response(&mut s, p, m, &find, now);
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

    fn live_value(
        &self,
        local: &str,
        path: &DavPath,
        m: &Metadata,
        now: Instant,
    ) -> Option<String> {
        match local {
            "resourcetype" => Some(if m.is_dir {
                "<D:collection/>".to_owned()
            } else {
                String::new()
            }),
            "creationdate" => m.created.and_then(rfc3339),
            "getlastmodified" => m.modified.and_then(unix_secs).map(format_http_date),
            "getcontentlength" if !m.is_dir => Some(m.len.to_string()),
            "getcontenttype" if !m.is_dir => Some(escape(&self.content_type(path)).into_owned()),
            "getetag" if !m.is_dir => Some(escape(&m.etag()).into_owned()),
            "supportedlock" => Some(
                "<D:lockentry><D:lockscope><D:exclusive/></D:lockscope>\
                 <D:locktype><D:write/></D:locktype></D:lockentry>\
                 <D:lockentry><D:lockscope><D:shared/></D:lockscope>\
                 <D:locktype><D:write/></D:locktype></D:lockentry>"
                    .to_owned(),
            ),
            "lockdiscovery" => {
                let mut s = String::new();
                for l in self.locks.covering(path) {
                    self.write_activelock(&mut s, &l, now);
                }
                Some(s)
            }
            _ => None,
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
            escape(&l.root.href(&self.prefix, collection)),
        );
    }

    fn write_response(
        &self,
        s: &mut String,
        path: &DavPath,
        m: &Metadata,
        find: &Find,
        now: Instant,
    ) {
        let dead = self.props.get(path);
        let mut ok = String::new();
        let mut missing = String::new();
        let dav_prop = |out: &mut String, local: &str, value: &str| {
            if value.is_empty() {
                let _ = write!(out, "<D:{local}/>");
            } else {
                let _ = write!(out, "<D:{local}>{value}</D:{local}>");
            }
        };
        match find {
            Find::AllProp | Find::PropName => {
                let names = !matches!(find, Find::AllProp);
                for local in LIVE {
                    if let Some(v) = self.live_value(local, path, m, now) {
                        dav_prop(&mut ok, local, if names { "" } else { &v });
                    }
                }
                for d in &dead {
                    if d.name.ns == DAV && LIVE.contains(&d.name.local.as_str()) {
                        continue;
                    }
                    if names {
                        xml::write_element(&mut ok, &Element::new(d.name.clone()), "");
                    } else {
                        xml::write_element(&mut ok, d, "");
                    }
                }
            }
            Find::Prop(want) => {
                for n in want {
                    let live = if n.ns == DAV {
                        self.live_value(&n.local, path, m, now)
                    } else {
                        None
                    };
                    if let Some(v) = live {
                        dav_prop(&mut ok, &n.local, &v);
                    } else if let Some(d) = dead.iter().find(|d| d.name == *n) {
                        xml::write_element(&mut ok, d, "");
                    } else if n.ns == DAV {
                        dav_prop(&mut missing, &n.local, "");
                    } else {
                        xml::write_element(&mut missing, &Element::new(n.clone()), "");
                    }
                }
            }
        }
        let _ = write!(
            s,
            "<D:response><D:href>{}</D:href>",
            escape(&path.href(&self.prefix, m.is_dir))
        );
        for (props, code) in [(ok, 200), (missing, 404)] {
            if !props.is_empty() || (code == 200 && matches!(find, Find::AllProp | Find::PropName))
            {
                let _ = write!(
                    s,
                    "<D:propstat><D:prop>{props}</D:prop><D:status>{}</D:status></D:propstat>",
                    status_line(code)
                );
            }
        }
        s.push_str("</D:response>");
    }

    // --- PROPPATCH ---------------------------------------------------------------------------

    fn proppatch(&self, req: &Request, path: &DavPath, tokens: &[String]) -> Response {
        let meta = match self.meta(path) {
            Ok(Some(m)) => m,
            Ok(None) => return status(404),
            Err(c) => return status(c),
        };
        if let Err(root) = self.locks.check(path, false, tokens) {
            return self.locked(&root);
        }
        let Ok(root) = xml::parse(&req.body) else {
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
        let protected = |n: &Name| n.ns == DAV && LIVE.contains(&n.local.as_str());
        let fails = ops.iter().any(|op| protected(&name_of(op)));
        let mut results: Vec<(Name, u16)> = ops
            .iter()
            .map(|op| {
                let n = name_of(op);
                let code = if protected(&n) {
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
            escape(&path.href(&self.prefix, meta.is_dir))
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

    fn lock(&self, req: &Request, path: &DavPath, tokens: &[String]) -> Response {
        let timeout = parse_timeout(
            req.headers.get("timeout"),
            self.default_timeout,
            self.max_timeout,
        );
        if req.body.iter().all(u8::is_ascii_whitespace) {
            // A refresh: the lock's token comes in the `If` header.
            for t in tokens {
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
            if let Err(root) = self.locks.check_member(path, tokens) {
                return self.locked(&root);
            }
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
                        escape(&other.root.href(&self.prefix, collection))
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
        }
        let code = if existing.is_some() { 200 } else { 201 };
        xml_response(code, self.lock_body(&lock)).header("lock-token", format!("<{}>", lock.token))
    }

    fn unlock(&self, req: &Request, path: &DavPath) -> Response {
        let Some(token) = req
            .headers
            .get("lock-token")
            .map(str::trim)
            .and_then(|t| t.strip_prefix('<'))
            .and_then(|t| t.strip_suffix('>'))
        else {
            return status(400);
        };
        if self.locks.unlock(token, path) {
            status(204)
        } else {
            dav_error(409, "<D:lock-token-matches-request-uri/>")
        }
    }
}

fn options() -> Response {
    status(200)
        .header("dav", "1, 2")
        .header("allow", ALLOW)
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
        assert_eq!(byte_range("bytes=0-4", 10), Ok(Some((0, 5))));
        assert_eq!(byte_range("bytes=5-", 10), Ok(Some((5, 5))));
        assert_eq!(byte_range("bytes=-3", 10), Ok(Some((7, 3))));
        assert_eq!(byte_range("bytes=8-100", 10), Ok(Some((8, 2))));
        assert_eq!(byte_range("bytes=10-", 10), Err(()));
        assert_eq!(byte_range("bytes=0-1,3-4", 10), Ok(None));
        assert_eq!(byte_range("items=0-1", 10), Ok(None));
        assert_eq!(byte_range("bytes=x-1", 10), Err(()));
    }

    #[test]
    fn etags() {
        assert!(etag_list_matches("\"a\", \"b\"", "\"b\"", false));
        assert!(!etag_list_matches("W/\"b\"", "\"b\"", false));
        assert!(etag_list_matches("W/\"b\"", "\"b\"", true));
        assert!(etag_list_matches("*", "\"b\"", false));
    }
}
