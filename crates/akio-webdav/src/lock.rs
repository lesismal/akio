//! Write locks (RFC 4918 sections 6 and 7), and the `If` header (section 10.4).
//!
//! The locks are kept by a [`LockSystem`]: [`MemLocks`], in memory, unless one of your own is
//! given ([`WebDav::lock_system`](crate::WebDav::lock_system)), as one shared by several
//! servers. In `MemLocks`, a lock's timeout is checked when the table is next consulted: an
//! expired lock is dropped then, so no timer runs.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::path::DavPath;

/// One write lock.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Lock {
    /// The lock token, a `urn:uuid:` URI.
    pub token: String,
    /// The resource the lock was taken on.
    pub root: DavPath,
    /// `Depth: infinity` (the lock covers every member below `root`) rather than 0.
    pub deep: bool,
    /// Exclusive rather than shared.
    pub exclusive: bool,
    /// The `DAV:owner` element the client sent, as XML.
    pub owner: Option<String>,
    /// Who took the lock ([`WebDav::principal`](crate::WebDav::principal)); `None` for
    /// anonymous. Its token counts as submitted only in this user's requests (RFC 4918
    /// section 6.4).
    pub principal: Option<String>,
    /// The granted timeout, `None` for infinite.
    pub timeout: Option<Duration>,
    /// When it expires, `None` for never.
    pub expires: Option<Instant>,
}

impl Lock {
    /// A lock as a [`LockSystem`] of your own keeps it: `expires` is when it ends on this
    /// process's clock.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        token: String,
        root: DavPath,
        deep: bool,
        exclusive: bool,
        owner: Option<String>,
        principal: Option<String>,
        timeout: Option<Duration>,
        expires: Option<Instant>,
    ) -> Lock {
        Lock {
            token,
            root,
            deep,
            exclusive,
            owner,
            principal,
            timeout,
            expires,
        }
    }

    /// A lock as saved, to be [restored](MemLocks::restore).
    pub(crate) fn saved(
        token: String,
        root: DavPath,
        deep: bool,
        exclusive: bool,
        owner: Option<String>,
        principal: Option<String>,
        timeout: Option<Duration>,
    ) -> Lock {
        Lock {
            token,
            root,
            deep,
            exclusive,
            owner,
            principal,
            timeout,
            expires: None,
        }
    }

    /// Whether this lock covers `path`: it is the root, or below a deep lock's root.
    pub fn covers(&self, path: &DavPath) -> bool {
        self.root == *path || (self.deep && self.root.contains(path))
    }

    /// Whether this lock conflicts with `new`: they overlap and one of them is exclusive.
    pub fn conflicts(&self, new: &NewLock) -> bool {
        let overlaps = self.covers(&new.root) || (new.deep && new.root.contains(&self.root));
        overlaps && (self.exclusive || new.exclusive)
    }

    /// How long the lock has left, `None` for infinite.
    pub fn remaining(&self, now: Instant) -> Option<Duration> {
        self.expires.map(|e| e.saturating_duration_since(now))
    }
}

/// A new lock asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NewLock {
    /// The resource to lock.
    pub root: DavPath,
    /// `Depth: infinity` rather than 0.
    pub deep: bool,
    /// Exclusive rather than shared.
    pub exclusive: bool,
    /// The `DAV:owner` element, as XML.
    pub owner: Option<String>,
    /// Who asks for it.
    pub principal: Option<String>,
    /// The timeout to grant, `None` for infinite.
    pub timeout: Option<Duration>,
}

impl NewLock {
    /// A lock to ask a [`LockSystem`] for, as a server asks: on `root`, deep or not, exclusive or
    /// shared, with its `DAV:owner` XML, its user and the timeout to grant.
    pub fn new(
        root: DavPath,
        deep: bool,
        exclusive: bool,
        owner: Option<String>,
        principal: Option<String>,
        timeout: Option<Duration>,
    ) -> NewLock {
        NewLock {
            root,
            deep,
            exclusive,
            owner,
            principal,
            timeout,
        }
    }
}

/// Why a [`LockSystem`] could not do what was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LockError {
    /// A lock conflicting with the one asked for is held (answered 423).
    Conflict(Box<Lock>),
    /// A change is refused: a lock rooted here covers it and the request submitted none of its
    /// tokens (answered 423).
    Locked(DavPath),
    /// As many locks as allowed are held (answered 503 with `Retry-After`).
    TooManyLocks,
    /// The locks cannot be reached now, as a shared store that is down (answered 503 with
    /// `Retry-After`).
    Unavailable(String),
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LockError::Conflict(l) => write!(f, "a conflicting lock is held on {}", l.root),
            LockError::Locked(p) => write!(f, "{p} is locked"),
            LockError::TooManyLocks => f.write_str("too many locks"),
            LockError::Unavailable(why) => write!(f, "the locks are unavailable: {why}"),
        }
    }
}

impl std::error::Error for LockError {}

/// Where a [`WebDav`](crate::WebDav)'s locks are kept. [`MemLocks`] keeps them in memory; one
/// of your own may keep them where several servers share them. Its calls are made where the
/// server's file system work runs (off the I/O threads) and may block, within a timeout of
/// their own: a store that cannot be reached answers [`LockError::Unavailable`].
///
/// Every method but [`check`](Self::check) sees only live locks (not expired).
pub trait LockSystem: Send + Sync + 'static {
    /// Takes a lock: [`LockError::Conflict`] with a conflicting lock when one is held
    /// ([`Lock::conflicts`]), [`LockError::TooManyLocks`] past a bound of its own.
    fn lock(&self, new: NewLock) -> Result<Lock, LockError>;

    /// Gives the lock `token` the timeout `timeout` from now, if it covers `path`; `None` when
    /// there is no such lock.
    fn refresh(
        &self,
        token: &str,
        path: &DavPath,
        timeout: Option<Duration>,
    ) -> Result<Option<Lock>, LockError>;

    /// Removes the lock `token` if it covers `path`; whether it did.
    fn unlock(&self, token: &str, path: &DavPath) -> Result<bool, LockError>;

    /// Removes `lock`, as [`get`](Self::get) returned it, once the caller has checked that it
    /// covers the request's path; whether it was still held. `UNLOCK` ends with it. By default
    /// [`unlock`](Self::unlock) at the lock's root; a system whose every call is a round trip
    /// (one in Redis, say) removes the token alone, without looking the lock up again.
    fn release(&self, lock: &Lock) -> Result<bool, LockError> {
        self.unlock(&lock.token, &lock.root)
    }

    /// The lock `token`.
    fn get(&self, token: &str) -> Result<Option<Lock>, LockError>;

    /// The locks covering `path`.
    fn covering(&self, path: &DavPath) -> Result<Vec<Lock>, LockError>;

    /// Checks a change to `path` (and, with `deep`, to everything below it): when locks cover
    /// `path`, the token of one of them must be in `submitted` (one holder of shared locks may
    /// write); with `deep`, the same for each resource below it that holds locks of its own.
    /// [`LockError::Locked`] names the root of a lock whose token is missing.
    fn check(&self, path: &DavPath, deep: bool, submitted: &[String]) -> Result<(), LockError>;

    /// Drops the locks rooted at or below `path` (its resources are gone or moved away).
    fn remove_tree(&self, path: &DavPath) -> Result<(), LockError>;
}

/// A new `urn:uuid:` lock token.
pub fn new_token() -> String {
    let mut b = [0u8; 16];
    if akio_crypto::rand::fill_random(&mut b).is_err() {
        // The system's generator failing is not expected; fall back to a unique, if guessable,
        // token rather than refuse the lock.
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        b[..8].copy_from_slice(&n.to_be_bytes());
        b[8..].copy_from_slice(&(t as u64).to_be_bytes());
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

/// Locks in memory, by token, at most [`max`](Self::set_max) of them (no bound by default).
#[derive(Debug)]
pub struct MemLocks {
    locks: Mutex<HashMap<String, Lock>>,
    max: AtomicUsize,
}

impl Default for MemLocks {
    fn default() -> MemLocks {
        MemLocks {
            locks: Mutex::default(),
            max: AtomicUsize::new(usize::MAX),
        }
    }
}

impl MemLocks {
    /// An empty table holding at most `max` locks.
    pub fn new(max: usize) -> MemLocks {
        MemLocks {
            locks: Mutex::default(),
            max: AtomicUsize::new(max),
        }
    }

    /// Bounds the locks held; a lock past it is refused ([`LockError::TooManyLocks`]). Those
    /// held already stay.
    pub fn set_max(&self, max: usize) {
        self.max.store(max, Ordering::Relaxed);
    }

    /// The bound [`set_max`](Self::set_max) set.
    pub fn max(&self) -> usize {
        self.max.load(Ordering::Relaxed)
    }

    fn table(&self) -> MutexGuard<'_, HashMap<String, Lock>> {
        let mut t = self
            .locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        t.retain(|_, l| l.expires.is_none_or(|e| e > now));
        t
    }

    /// How many live locks there are.
    pub fn len(&self) -> usize {
        self.table().len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The live locks.
    pub fn list(&self) -> Vec<Lock> {
        self.table().values().cloned().collect()
    }

    /// Removes the lock `token`, wherever it is (an administrator's removal of a lock a
    /// client left); whether there was one.
    pub fn remove(&self, token: &str) -> bool {
        self.table().remove(token).is_some()
    }

    /// The live locks, each with when it expires by the wall clock (`None`: never), for
    /// saving.
    pub(crate) fn snapshot(&self) -> Vec<(Lock, Option<std::time::SystemTime>)> {
        let now = Instant::now();
        let wall = std::time::SystemTime::now();
        self.table()
            .values()
            .map(|l| (l.clone(), l.remaining(now).map(|d| wall + d)))
            .collect()
    }

    /// Puts saved locks back; those expired meanwhile are left out.
    pub(crate) fn restore(&self, locks: Vec<(Lock, Option<std::time::SystemTime>)>) {
        let now = Instant::now();
        let wall = std::time::SystemTime::now();
        let mut t = self.table();
        for (mut l, until) in locks {
            l.expires = match until {
                None => None,
                Some(u) => match u.duration_since(wall) {
                    Ok(d) if !d.is_zero() => Some(now + d),
                    _ => continue,
                },
            };
            t.insert(l.token.clone(), l);
        }
    }
}

impl LockSystem for MemLocks {
    fn lock(&self, new: NewLock) -> Result<Lock, LockError> {
        let mut t = self.table();
        if let Some(l) = t.values().find(|l| l.conflicts(&new)) {
            return Err(LockError::Conflict(Box::new(l.clone())));
        }
        if t.len() >= self.max() {
            return Err(LockError::TooManyLocks);
        }
        let lock = Lock {
            token: new_token(),
            root: new.root,
            deep: new.deep,
            exclusive: new.exclusive,
            owner: new.owner,
            principal: new.principal,
            timeout: new.timeout,
            expires: new.timeout.map(|d| Instant::now() + d),
        };
        t.insert(lock.token.clone(), lock.clone());
        Ok(lock)
    }

    fn refresh(
        &self,
        token: &str,
        path: &DavPath,
        timeout: Option<Duration>,
    ) -> Result<Option<Lock>, LockError> {
        let mut t = self.table();
        let Some(l) = t.get_mut(token) else {
            return Ok(None);
        };
        if !l.covers(path) {
            return Ok(None);
        }
        l.timeout = timeout;
        l.expires = timeout.map(|d| Instant::now() + d);
        Ok(Some(l.clone()))
    }

    fn unlock(&self, token: &str, path: &DavPath) -> Result<bool, LockError> {
        let mut t = self.table();
        if t.get(token).is_some_and(|l| l.covers(path)) {
            t.remove(token);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn get(&self, token: &str) -> Result<Option<Lock>, LockError> {
        Ok(self.table().get(token).cloned())
    }

    fn covering(&self, path: &DavPath) -> Result<Vec<Lock>, LockError> {
        Ok(self
            .table()
            .values()
            .filter(|l| l.covers(path))
            .cloned()
            .collect())
    }

    fn check(&self, path: &DavPath, deep: bool, submitted: &[String]) -> Result<(), LockError> {
        let t = self.table();
        check_locks(t.values(), path, deep, submitted)
    }

    fn remove_tree(&self, path: &DavPath) -> Result<(), LockError> {
        self.table().retain(|_, l| !path.contains(&l.root));
        Ok(())
    }
}

/// The server's lock system, and its `MemLocks` when it is one.
#[derive(Clone)]
pub(crate) struct Locks {
    pub(crate) sys: std::sync::Arc<dyn LockSystem>,
    pub(crate) mem: Option<std::sync::Arc<MemLocks>>,
}

impl Locks {
    pub(crate) fn mem(m: std::sync::Arc<MemLocks>) -> Locks {
        Locks {
            sys: m.clone(),
            mem: Some(m),
        }
    }

    pub(crate) fn of(sys: std::sync::Arc<dyn LockSystem>) -> Locks {
        Locks { sys, mem: None }
    }

    pub(crate) fn check(
        &self,
        path: &DavPath,
        deep: bool,
        submitted: &[String],
    ) -> Result<(), LockError> {
        self.sys.check(path, deep, submitted)
    }

    /// Checks adding or removing the member `path` against the locks on its parent
    /// collection (a depth-0 lock protects the membership of the collection it is on).
    pub(crate) fn check_member(
        &self,
        path: &DavPath,
        submitted: &[String],
    ) -> Result<(), LockError> {
        match path.parent() {
            Some(parent) => self.sys.check(&parent, false, submitted),
            None => Ok(()),
        }
    }

    /// The lock `token`.
    pub(crate) fn get(&self, token: &str) -> Result<Option<Lock>, LockError> {
        self.sys.get(token)
    }

    /// The locks covering `path`; none when they cannot be reached.
    pub(crate) fn covering(&self, path: &DavPath) -> Vec<Lock> {
        self.sys.covering(path).unwrap_or_default()
    }

    /// Drops the locks rooted at or below `path`; those of a store out of reach expire.
    pub(crate) fn remove_tree(&self, path: &DavPath) {
        let _ = self.sys.remove_tree(path);
    }
}

/// [`LockSystem::check`] over `locks`, the live locks of a table, for a lock system of your
/// own that holds its locks where it can look at them all.
pub fn check_locks<'a>(
    locks: impl Iterator<Item = &'a Lock> + Clone,
    path: &DavPath,
    deep: bool,
    submitted: &[String],
) -> Result<(), LockError> {
    let held = |l: &Lock| submitted.contains(&l.token);
    let mut covering = locks.clone().filter(|l| l.covers(path)).peekable();
    if let Some(first) = covering.peek() {
        let first = first.root.clone();
        if !covering.any(held) {
            return Err(LockError::Locked(first));
        }
    }
    if deep {
        for l in locks
            .clone()
            .filter(|l| !l.covers(path) && path.contains(&l.root))
        {
            let ok = locks.clone().any(|o| o.root == l.root && held(o));
            if !ok {
                return Err(LockError::Locked(l.root.clone()));
            }
        }
    }
    Ok(())
}

/// Reads a `Timeout` header: the first of its comma-separated values that parses, capped at
/// `max`. `Infinite` grants `max`; no header grants `default`.
pub(crate) fn parse_timeout(h: Option<&str>, default: Duration, max: Duration) -> Duration {
    let Some(h) = h else {
        return default.min(max);
    };
    for v in h.split(',') {
        let v = v.trim();
        if v.eq_ignore_ascii_case("infinite") {
            return max;
        }
        if let Some(n) = v
            .strip_prefix("Second-")
            .and_then(|n| n.parse::<u64>().ok())
        {
            return Duration::from_secs(n).min(max);
        }
    }
    default.min(max)
}

/// One condition of an `If` header list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Cond {
    /// A state token (a lock token, or anything else in angle brackets).
    Token(String),
    /// An entity tag, quotes included.
    Etag(String),
}

/// One list of an `If` header: the resource it is tagged with (as sent), and its conditions
/// (`true` for one with `Not`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IfList {
    pub(crate) resource: Option<String>,
    pub(crate) conds: Vec<(bool, Cond)>,
}

/// Parses an `If` header (RFC 4918 section 10.4); `None` when it is malformed.
pub(crate) fn parse_if(h: &str) -> Option<Vec<IfList>> {
    let mut out = Vec::new();
    let mut tag: Option<String> = None;
    let mut s = h.trim_start();
    let mut tagged: Option<bool> = None;
    while !s.is_empty() {
        if let Some(r) = s.strip_prefix('<') {
            let end = r.find('>')?;
            if tagged == Some(false) {
                return None;
            }
            tagged = Some(true);
            tag = Some(r[..end].to_owned());
            s = r[end + 1..].trim_start();
            if !s.starts_with('(') {
                return None;
            }
        } else {
            let r = s.strip_prefix('(')?;
            if tagged.is_none() {
                tagged = Some(false);
            }
            let mut conds = Vec::new();
            let mut r = r.trim_start();
            loop {
                if let Some(rest) = r.strip_prefix(')') {
                    r = rest;
                    break;
                }
                let mut not = false;
                if r.get(..3).is_some_and(|w| w.eq_ignore_ascii_case("not")) {
                    not = true;
                    r = r[3..].trim_start();
                }
                if let Some(rest) = r.strip_prefix('<') {
                    let end = rest.find('>')?;
                    conds.push((not, Cond::Token(rest[..end].to_owned())));
                    r = rest[end + 1..].trim_start();
                } else {
                    let rest = r.strip_prefix('[')?;
                    let end = rest.find(']')?;
                    conds.push((not, Cond::Etag(rest[..end].trim().to_owned())));
                    r = rest[end + 1..].trim_start();
                }
            }
            if conds.is_empty() {
                return None;
            }
            out.push(IfList {
                resource: tag.clone(),
                conds,
            });
            s = r.trim_start();
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> DavPath {
        DavPath::parse(s, "").unwrap()
    }

    fn new(root: &str, deep: bool, exclusive: bool) -> NewLock {
        NewLock {
            root: p(root),
            deep,
            exclusive,
            owner: None,
            principal: None,
            timeout: Some(Duration::from_secs(60)),
        }
    }

    #[test]
    fn conflicts() {
        let m = MemLocks::default();
        let a = m.lock(new("/a", true, true)).unwrap();
        assert!(a.token.starts_with("urn:uuid:"));
        assert_eq!(a.token.len(), "urn:uuid:".len() + 36);
        // Below a deep exclusive lock: conflict.
        match m.lock(new("/a/b", false, false)) {
            Err(LockError::Conflict(l)) => assert_eq!(l.token, a.token),
            other => panic!("{other:?}"),
        }
        // A deep lock above it: conflict.
        assert!(m.lock(new("/", true, false)).is_err());
        // A depth-0 lock above it: no conflict.
        assert!(m.lock(new("/", false, true)).is_ok());
        // Shared locks share.
        let s1 = m.lock(new("/s", false, false)).unwrap();
        let s2 = m.lock(new("/s", false, false)).unwrap();
        assert_ne!(s1.token, s2.token);
        assert!(m.lock(new("/s", false, true)).is_err());
        // Either shared holder may write.
        assert!(
            m.check(&p("/s"), false, std::slice::from_ref(&s2.token))
                .is_ok()
        );
        assert_eq!(
            m.check(&p("/s"), false, &[]),
            Err(LockError::Locked(p("/s")))
        );
    }

    #[test]
    fn checks() {
        let m = MemLocks::default();
        let a = m.lock(new("/a", true, true)).unwrap();
        let none: Vec<String> = Vec::new();
        assert_eq!(
            m.check(&p("/a/x"), false, &none),
            Err(LockError::Locked(p("/a")))
        );
        assert!(
            m.check(&p("/a/x"), false, std::slice::from_ref(&a.token))
                .is_ok()
        );
        assert!(m.check(&p("/b"), false, &none).is_ok());
        // Deleting the root deeply touches the lock below it.
        assert_eq!(
            m.check(&p("/"), true, &none),
            Err(LockError::Locked(p("/a")))
        );
        assert!(m.check(&p("/"), false, &none).is_ok());
        assert_eq!(
            m.check(&p("/a/new").parent().unwrap(), false, &none),
            Err(LockError::Locked(p("/a")))
        );
        assert!(!m.unlock(&a.token, &p("/b")).unwrap());
        assert!(m.unlock(&a.token, &p("/a/x")).unwrap());
        assert!(m.check(&p("/a/x"), false, &none).is_ok());
    }

    #[test]
    fn expiry_without_a_timer() {
        let m = MemLocks::default();
        let mut n = new("/a", false, true);
        n.timeout = Some(Duration::ZERO);
        let l = m.lock(n).unwrap();
        assert!(m.get(&l.token).unwrap().is_none());
        assert!(m.lock(new("/a", false, true)).is_ok());
    }

    #[test]
    fn bounded() {
        let m = MemLocks::new(2);
        let a = m.lock(new("/a", false, true)).unwrap();
        m.lock(new("/b", false, true)).unwrap();
        assert_eq!(m.lock(new("/c", false, true)), Err(LockError::TooManyLocks));
        assert_eq!(m.len(), 2);
        assert!(m.remove(&a.token));
        assert!(!m.remove(&a.token));
        m.lock(new("/c", false, true)).unwrap();
        m.set_max(usize::MAX);
        m.lock(new("/d", false, true)).unwrap();
        assert_eq!(m.list().len(), 3);
    }

    #[test]
    fn timeouts() {
        let d = Duration::from_secs(3600);
        let max = Duration::from_secs(86400);
        assert_eq!(parse_timeout(None, d, max), d);
        assert_eq!(
            parse_timeout(Some("Second-10"), d, max),
            Duration::from_secs(10)
        );
        assert_eq!(parse_timeout(Some("Infinite, Second-10"), d, max), max);
        assert_eq!(parse_timeout(Some("Second-999999999"), d, max), max);
        assert_eq!(
            parse_timeout(Some("junk, Second-5"), d, max),
            Duration::from_secs(5)
        );
        assert_eq!(parse_timeout(Some("junk"), d, max), d);
    }

    #[test]
    fn if_header() {
        let l = parse_if("(<urn:uuid:1> [\"e1\"]) (Not <DAV:no-lock>)").unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].resource, None);
        assert_eq!(
            l[0].conds,
            vec![
                (false, Cond::Token("urn:uuid:1".into())),
                (false, Cond::Etag("\"e1\"".into()))
            ]
        );
        assert_eq!(l[1].conds, vec![(true, Cond::Token("DAV:no-lock".into()))]);
        let t = parse_if("<http://h/a> (<urn:x>) <http://h/b> ([W/\"x\"]) (Not[\"y\"])").unwrap();
        assert_eq!(t.len(), 3);
        assert_eq!(t[0].resource.as_deref(), Some("http://h/a"));
        assert_eq!(t[2].resource.as_deref(), Some("http://h/b"));
        assert_eq!(t[2].conds, vec![(true, Cond::Etag("\"y\"".into()))]);
        for bad in [
            "",
            "()",
            "(中文)",
            "(n中)",
            "(<a>",
            "<a>",
            "(x)",
            "(<a>) <b> (<c>)",
            "<a> (<b>) (<c>) x",
        ] {
            assert!(parse_if(bad).is_none(), "{bad}");
        }
    }
}
