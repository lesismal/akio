//! Write locks (RFC 4918 sections 6 and 7) held in memory, and the `If` header (section 10.4).
//!
//! A lock's timeout is checked when the lock table is next consulted: an expired lock is
//! dropped then, so no timer runs.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::path::DavPath;

/// One write lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Lock {
    /// The lock token, a `urn:uuid:` URI.
    pub(crate) token: String,
    /// The resource the lock was taken on.
    pub(crate) root: DavPath,
    /// `Depth: infinity` (the lock covers every member below `root`) rather than 0.
    pub(crate) deep: bool,
    /// Exclusive rather than shared.
    pub(crate) exclusive: bool,
    /// The `DAV:owner` element the client sent, as XML.
    pub(crate) owner: Option<String>,
    /// The granted timeout, `None` for infinite.
    pub(crate) timeout: Option<Duration>,
    expires: Option<Instant>,
}

impl Lock {
    /// A lock as saved, to be [restored](LockManager::restore).
    pub(crate) fn saved(
        token: String,
        root: DavPath,
        deep: bool,
        exclusive: bool,
        owner: Option<String>,
        timeout: Option<Duration>,
    ) -> Lock {
        Lock {
            token,
            root,
            deep,
            exclusive,
            owner,
            timeout,
            expires: None,
        }
    }

    /// Whether this lock covers `path`: it is the root, or below a deep lock's root.
    pub(crate) fn covers(&self, path: &DavPath) -> bool {
        self.root == *path || (self.deep && self.root.contains(path))
    }

    /// How long the lock has left, `None` for infinite.
    pub(crate) fn remaining(&self, now: Instant) -> Option<Duration> {
        self.expires.map(|e| e.saturating_duration_since(now))
    }
}

/// The table of locks, by token.
#[derive(Debug, Default)]
pub(crate) struct LockManager {
    locks: Mutex<HashMap<String, Lock>>,
}

/// A new lock asked for.
pub(crate) struct NewLock {
    pub(crate) root: DavPath,
    pub(crate) deep: bool,
    pub(crate) exclusive: bool,
    pub(crate) owner: Option<String>,
    pub(crate) timeout: Option<Duration>,
}

fn new_token() -> String {
    let mut b = [0u8; 16];
    if akio_crypto::rand::fill_random(&mut b).is_err() {
        // The system's generator failing is not expected; fall back to a unique, if guessable,
        // token rather than refuse the lock.
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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

impl LockManager {
    fn table(&self) -> MutexGuard<'_, HashMap<String, Lock>> {
        let mut t = self
            .locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        t.retain(|_, l| l.expires.is_none_or(|e| e > now));
        t
    }

    /// Takes a lock, or returns the existing lock it conflicts with.
    pub(crate) fn lock(&self, new: NewLock) -> Result<Lock, Lock> {
        let mut t = self.table();
        for l in t.values() {
            let overlaps = l.covers(&new.root) || (new.deep && new.root.contains(&l.root));
            if overlaps && (l.exclusive || new.exclusive) {
                return Err(l.clone());
            }
        }
        let lock = Lock {
            token: new_token(),
            root: new.root,
            deep: new.deep,
            exclusive: new.exclusive,
            owner: new.owner,
            timeout: new.timeout,
            expires: new.timeout.map(|d| Instant::now() + d),
        };
        t.insert(lock.token.clone(), lock.clone());
        Ok(lock)
    }

    /// Refreshes the lock `token` if it covers `path`.
    pub(crate) fn refresh(
        &self,
        token: &str,
        path: &DavPath,
        timeout: Option<Duration>,
    ) -> Option<Lock> {
        let mut t = self.table();
        let l = t.get_mut(token)?;
        if !l.covers(path) {
            return None;
        }
        l.timeout = timeout;
        l.expires = timeout.map(|d| Instant::now() + d);
        Some(l.clone())
    }

    /// Removes the lock `token` if it covers `path`.
    pub(crate) fn unlock(&self, token: &str, path: &DavPath) -> bool {
        let mut t = self.table();
        if t.get(token).is_some_and(|l| l.covers(path)) {
            t.remove(token);
            true
        } else {
            false
        }
    }

    /// The live lock `token`.
    pub(crate) fn get(&self, token: &str) -> Option<Lock> {
        self.table().get(token).cloned()
    }

    /// The locks covering `path`.
    pub(crate) fn covering(&self, path: &DavPath) -> Vec<Lock> {
        self.table()
            .values()
            .filter(|l| l.covers(path))
            .cloned()
            .collect()
    }

    /// Checks a change to `path` (and, with `deep`, to everything below it) against the
    /// locks: when locks cover `path`, the token of one of them must be in `submitted` (one
    /// holder of shared locks may write); with `deep`, the same for each resource below it
    /// that holds locks of its own. Returns the root of a lock whose token is missing.
    pub(crate) fn check(
        &self,
        path: &DavPath,
        deep: bool,
        submitted: &[String],
    ) -> Result<(), DavPath> {
        let t = self.table();
        let held = |l: &&Lock| submitted.contains(&l.token);
        let covering: Vec<&Lock> = t.values().filter(|l| l.covers(path)).collect();
        if !covering.is_empty() && !covering.iter().any(&held) {
            return Err(covering[0].root.clone());
        }
        if deep {
            for l in t
                .values()
                .filter(|l| !l.covers(path) && path.contains(&l.root))
            {
                let ok = t.values().any(|o| o.root == l.root && held(&o));
                if !ok {
                    return Err(l.root.clone());
                }
            }
        }
        Ok(())
    }

    /// Checks adding or removing the member `path` against the locks on its parent
    /// collection (a depth-0 lock protects the membership of the collection it is on).
    pub(crate) fn check_member(&self, path: &DavPath, submitted: &[String]) -> Result<(), DavPath> {
        match path.parent() {
            Some(parent) => self.check(&parent, false, submitted),
            None => Ok(()),
        }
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

    /// Drops the locks rooted at or below `path` (its resources are gone or moved away).
    pub(crate) fn remove_tree(&self, path: &DavPath) {
        self.table().retain(|_, l| !path.contains(&l.root));
    }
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
            timeout: Some(Duration::from_secs(60)),
        }
    }

    #[test]
    fn conflicts() {
        let m = LockManager::default();
        let a = m.lock(new("/a", true, true)).unwrap();
        assert!(a.token.starts_with("urn:uuid:"));
        assert_eq!(a.token.len(), "urn:uuid:".len() + 36);
        // Below a deep exclusive lock: conflict.
        assert_eq!(
            m.lock(new("/a/b", false, false)).unwrap_err().token,
            a.token
        );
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
        assert_eq!(m.check(&p("/s"), false, &[]), Err(p("/s")));
    }

    #[test]
    fn checks() {
        let m = LockManager::default();
        let a = m.lock(new("/a", true, true)).unwrap();
        let none: Vec<String> = Vec::new();
        assert_eq!(m.check(&p("/a/x"), false, &none), Err(p("/a")));
        assert!(
            m.check(&p("/a/x"), false, std::slice::from_ref(&a.token))
                .is_ok()
        );
        assert!(m.check(&p("/b"), false, &none).is_ok());
        // Deleting the root deeply touches the lock below it.
        assert_eq!(m.check(&p("/"), true, &none), Err(p("/a")));
        assert!(m.check(&p("/"), false, &none).is_ok());
        assert_eq!(m.check_member(&p("/a/new"), &none), Err(p("/a")));
        assert!(!m.unlock(&a.token, &p("/b")));
        assert!(m.unlock(&a.token, &p("/a/x")));
        assert!(m.check(&p("/a/x"), false, &none).is_ok());
    }

    #[test]
    fn expiry_without_a_timer() {
        let m = LockManager::default();
        let mut n = new("/a", false, true);
        n.timeout = Some(Duration::ZERO);
        let l = m.lock(n).unwrap();
        assert!(m.get(&l.token).is_none());
        assert!(m.lock(new("/a", false, true)).is_ok());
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
