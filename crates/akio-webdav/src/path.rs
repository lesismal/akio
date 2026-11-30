//! Resource paths: a request target's path, percent-decoded and normalized under the mount
//! prefix, so that no path a client sends can name anything outside the served tree.

use std::fmt;

/// A normalized resource path: `/` for the root, otherwise `/a/b` with every segment
/// percent-decoded, never empty, `.` or `..`, and free of `/`, `\` and NUL.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DavPath(String);

/// Why a path was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathError {
    /// Not under the mount prefix (a request for it answers 404; a `Destination` 502).
    OutsidePrefix,
    /// Bad percent-encoding, not UTF-8, or a segment holding `/`, `\` or NUL.
    Invalid,
    /// A `..` that would climb above the root.
    Traversal,
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PathError::OutsidePrefix => "outside the mount prefix",
            PathError::Invalid => "invalid path",
            PathError::Traversal => "path climbs above the root",
        })
    }
}

impl std::error::Error for PathError {}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode(seg: &str) -> Option<String> {
    let b = seg.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hi = hex(*b.get(i + 1)?)?;
            let lo = hex(*b.get(i + 2)?)?;
            out.push(hi << 4 | lo);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Normalizes a mount prefix: `""` for the root, otherwise `/a/b` (as sent, still encoded).
pub(crate) fn normalize_prefix(p: &str) -> String {
    let t = p.trim_matches('/');
    if t.is_empty() {
        String::new()
    } else {
        format!("/{t}")
    }
}

impl DavPath {
    /// The root.
    pub fn root() -> DavPath {
        DavPath("/".to_owned())
    }

    /// Parses `raw` (a target's path, percent-encoded, without the query) under `prefix` (as
    /// normalized by the server: `""` or `/a/b`). Empty segments and `.` are dropped and `..`
    /// removes the segment before it.
    pub fn parse(raw: &str, prefix: &str) -> Result<DavPath, PathError> {
        let rest = if prefix.is_empty() {
            raw
        } else {
            let r = raw.strip_prefix(prefix).ok_or(PathError::OutsidePrefix)?;
            if !(r.is_empty() || r.starts_with('/')) {
                return Err(PathError::OutsidePrefix);
            }
            r
        };
        if !rest.is_empty() && !rest.starts_with('/') {
            return Err(PathError::Invalid);
        }
        let mut segs: Vec<String> = Vec::new();
        for raw_seg in rest.split('/') {
            let seg = decode(raw_seg).ok_or(PathError::Invalid)?;
            if seg.contains(['/', '\\', '\0']) {
                return Err(PathError::Invalid);
            }
            match seg.as_str() {
                "" | "." => {}
                ".." => {
                    if segs.pop().is_none() {
                        return Err(PathError::Traversal);
                    }
                }
                _ => segs.push(seg),
            }
        }
        Ok(DavPath::from_segments(&segs))
    }

    fn from_segments(segs: &[String]) -> DavPath {
        if segs.is_empty() {
            return DavPath::root();
        }
        let mut s = String::new();
        for seg in segs {
            s.push('/');
            s.push_str(seg);
        }
        DavPath(s)
    }

    /// The path as a string: `/` or `/a/b`, decoded.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this is the root.
    pub fn is_root(&self) -> bool {
        self.0 == "/"
    }

    /// The decoded segments, none for the root.
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/').filter(|s| !s.is_empty())
    }

    /// The last segment, `""` for the root.
    pub fn name(&self) -> &str {
        self.segments().last().unwrap_or("")
    }

    /// The parent collection, `None` for the root.
    pub fn parent(&self) -> Option<DavPath> {
        if self.is_root() {
            return None;
        }
        let at = self.0.rfind('/').unwrap_or(0);
        if at == 0 {
            Some(DavPath::root())
        } else {
            Some(DavPath(self.0[..at].to_owned()))
        }
    }

    /// The member `name` of this collection; `None` when `name` is not one plain segment.
    pub fn join(&self, name: &str) -> Option<DavPath> {
        if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
            return None;
        }
        if self.is_root() {
            Some(DavPath(format!("/{name}")))
        } else {
            Some(DavPath(format!("{}/{name}", self.0)))
        }
    }

    /// Whether `other` is this path or lies below it.
    pub fn contains(&self, other: &DavPath) -> bool {
        self.is_root()
            || other.0 == self.0
            || (other.0.starts_with(&self.0) && other.0.as_bytes().get(self.0.len()) == Some(&b'/'))
    }

    /// `other` moved from below this path to below `to` (`None` when it is not below this).
    pub fn rebase(&self, other: &DavPath, to: &DavPath) -> Option<DavPath> {
        if !self.contains(other) {
            return None;
        }
        let tail = if self.is_root() {
            &other.0[..]
        } else {
            &other.0[self.0.len()..]
        };
        if tail.is_empty() || tail == "/" {
            return Some(to.clone());
        }
        if to.is_root() {
            Some(DavPath(tail.to_owned()))
        } else {
            Some(DavPath(format!("{}{tail}", to.0)))
        }
    }

    /// The URL path of this resource under `prefix`, percent-encoded, with a trailing slash
    /// for a collection.
    pub fn href(&self, prefix: &str, collection: bool) -> String {
        let mut s = String::with_capacity(prefix.len() + self.0.len() + 8);
        s.push_str(prefix);
        for seg in self.segments() {
            s.push('/');
            for &b in seg.as_bytes() {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                    s.push(b as char);
                } else {
                    s.push_str(&format!("%{b:02X}"));
                }
            }
        }
        if collection || s.is_empty() {
            s.push('/');
        }
        s
    }
}

impl fmt::Display for DavPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The path of a URI in a `Destination` or `If` header: an absolute URI's authority dropped,
/// the query and fragment dropped. Returns the authority too (`None` for an absolute path).
pub(crate) fn uri_path(uri: &str) -> Option<(Option<&str>, &str)> {
    let uri = uri.split(['?', '#']).next().unwrap_or("");
    if uri.starts_with('/') {
        return Some((None, uri));
    }
    let (_, rest) = uri.split_once("://")?;
    match rest.find('/') {
        Some(at) => Some((Some(&rest[..at]), &rest[at..])),
        None => Some((Some(rest), "/")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> DavPath {
        DavPath::parse(s, "").unwrap()
    }

    #[test]
    fn normalizes() {
        assert_eq!(p("/").as_str(), "/");
        assert_eq!(p("").as_str(), "/");
        assert_eq!(p("/a//b/./c/").as_str(), "/a/b/c");
        assert_eq!(p("/a/../b").as_str(), "/b");
        assert_eq!(p("/a%20b/%E4%B8%AD").as_str(), "/a b/中");
    }

    #[test]
    fn refuses_traversal_and_bad_segments() {
        assert_eq!(DavPath::parse("/..", ""), Err(PathError::Traversal));
        assert_eq!(
            DavPath::parse("/a/../../etc", ""),
            Err(PathError::Traversal)
        );
        assert_eq!(DavPath::parse("/%2e%2e/x", ""), Err(PathError::Traversal));
        assert_eq!(DavPath::parse("/a%2Fb", ""), Err(PathError::Invalid));
        assert_eq!(DavPath::parse("/a%5C..", ""), Err(PathError::Invalid));
        assert_eq!(DavPath::parse("/a%00", ""), Err(PathError::Invalid));
        assert_eq!(DavPath::parse("/a%zz", ""), Err(PathError::Invalid));
        assert_eq!(DavPath::parse("/a%ff", ""), Err(PathError::Invalid));
        assert_eq!(DavPath::parse("a", ""), Err(PathError::Invalid));
    }

    #[test]
    fn prefix() {
        assert_eq!(DavPath::parse("/dav", "/dav").unwrap().as_str(), "/");
        assert_eq!(DavPath::parse("/dav/x", "/dav").unwrap().as_str(), "/x");
        assert_eq!(
            DavPath::parse("/davx", "/dav"),
            Err(PathError::OutsidePrefix)
        );
        assert_eq!(DavPath::parse("/x", "/dav"), Err(PathError::OutsidePrefix));
        assert_eq!(normalize_prefix("/dav/"), "/dav");
        assert_eq!(normalize_prefix("/"), "");
    }

    #[test]
    fn relations() {
        let a = p("/a");
        assert!(a.contains(&p("/a/b")));
        assert!(a.contains(&a));
        assert!(!a.contains(&p("/ab")));
        assert!(DavPath::root().contains(&a));
        assert_eq!(p("/a/b").parent(), Some(a.clone()));
        assert_eq!(a.parent(), Some(DavPath::root()));
        assert_eq!(DavPath::root().parent(), None);
        assert_eq!(a.join("c"), Some(p("/a/c")));
        assert_eq!(a.join(".."), None);
        assert_eq!(a.rebase(&p("/a/b/c"), &p("/z")), Some(p("/z/b/c")));
        assert_eq!(a.rebase(&a, &p("/z")), Some(p("/z")));
        assert_eq!(a.rebase(&p("/b"), &p("/z")), None);
        assert_eq!(p("/x y/中").name(), "中");
    }

    #[test]
    fn hrefs() {
        assert_eq!(DavPath::root().href("", true), "/");
        assert_eq!(DavPath::root().href("/dav", true), "/dav/");
        assert_eq!(DavPath::root().href("", false), "/");
        assert_eq!(p("/a b/c&d").href("/dav", false), "/dav/a%20b/c%26d");
        assert_eq!(p("/dir").href("", true), "/dir/");
        // An href parses back to the same path.
        let mut x = DavPath::root();
        for seg in ["sp ace", "%", "中", "'\"?#"] {
            x = x.join(seg).unwrap();
        }
        assert_eq!(DavPath::parse(&x.href("/m", false), "/m").unwrap(), x);
    }

    #[test]
    fn uris() {
        assert_eq!(uri_path("http://h:1/a/b?q"), Some((Some("h:1"), "/a/b")));
        assert_eq!(uri_path("/a"), Some((None, "/a")));
        assert_eq!(uri_path("https://h"), Some((Some("h"), "/")));
        assert_eq!(uri_path("a/b"), None);
    }
}
