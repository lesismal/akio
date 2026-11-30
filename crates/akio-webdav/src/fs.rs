//! The storage a [`WebDav`](crate::WebDav) server serves: the [`FileSystem`] trait, a local
//! directory ([`LocalFs`]) and an in-memory tree ([`MemFs`]).

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::SystemTime;

use crate::path::DavPath;

/// What a [`FileSystem`] knows of one resource.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Metadata {
    /// A collection (directory) rather than a file.
    pub is_dir: bool,
    /// The file's length in bytes (0 for a collection).
    pub len: u64,
    /// When the content last changed.
    pub modified: Option<SystemTime>,
    /// When the resource was made.
    pub created: Option<SystemTime>,
    /// A strong entity tag, quotes included; `None` lets the server make one from the length
    /// and modification time.
    pub etag: Option<String>,
}

impl Metadata {
    /// A file of `len` bytes.
    pub fn file(len: u64, modified: Option<SystemTime>) -> Metadata {
        Metadata {
            is_dir: false,
            len,
            modified,
            created: None,
            etag: None,
        }
    }

    /// A collection.
    pub fn dir(modified: Option<SystemTime>) -> Metadata {
        Metadata {
            is_dir: true,
            len: 0,
            modified,
            created: None,
            etag: None,
        }
    }

    /// Sets when the resource was made.
    #[must_use]
    pub fn with_created(mut self, created: Option<SystemTime>) -> Metadata {
        self.created = created;
        self
    }

    /// Sets the entity tag (quotes included).
    #[must_use]
    pub fn with_etag(mut self, etag: impl Into<String>) -> Metadata {
        self.etag = Some(etag.into());
        self
    }

    /// The entity tag: the one given, or one made from the length and modification time.
    pub fn etag(&self) -> String {
        if let Some(e) = &self.etag {
            return e.clone();
        }
        let nanos = self
            .modified
            .and_then(|m| m.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        format!("\"{:x}-{nanos:x}\"", self.len)
    }
}

/// A file's content as [`FileSystem::read`] gives it.
#[derive(Debug)]
#[non_exhaustive]
pub enum Content {
    /// The bytes themselves.
    Bytes(Arc<Vec<u8>>),
    /// An open file of `len` bytes, sent from the file (`sendfile` where the backend can).
    File {
        /// The open file.
        file: std::fs::File,
        /// Its length when opened.
        len: u64,
    },
}

/// The storage behind a WebDAV tree. Paths are normalized ([`DavPath`]): no implementation
/// sees `..` or an empty segment. The server makes recursive operations (a collection's
/// `DELETE`, `COPY`) out of these single-resource ones, and checks a resource's parent
/// itself, so each call may assume the parent of the path it is given exists.
///
/// The calls run off the I/O threads (on the engine's logical pool) and may block. Errors are
/// mapped to statuses: `NotFound` 404, `PermissionDenied` 403, `StorageFull` 507,
/// `AlreadyExists` 405 (`MKCOL`) or 412, `DirectoryNotEmpty` 409, others 500.
pub trait FileSystem: Send + Sync + 'static {
    /// The resource at `path`.
    fn metadata(&self, path: &DavPath) -> io::Result<Metadata>;

    /// The names of the members of the collection at `path`, in any order.
    fn read_dir(&self, path: &DavPath) -> io::Result<Vec<String>>;

    /// The content of the file at `path`.
    fn read(&self, path: &DavPath) -> io::Result<Content>;

    /// Makes the file at `path` hold `data`, creating it or replacing what it held.
    fn write(&self, path: &DavPath, data: &[u8]) -> io::Result<()>;

    /// Makes an empty collection at `path` (which does not exist).
    fn create_dir(&self, path: &DavPath) -> io::Result<()>;

    /// Removes the file at `path`.
    fn remove_file(&self, path: &DavPath) -> io::Result<()>;

    /// Removes the collection at `path`, which is empty.
    fn remove_dir(&self, path: &DavPath) -> io::Result<()>;

    /// Moves the resource at `from` (a collection with all it holds) to `to`, which does not
    /// exist. `Unsupported` makes the server copy and delete instead.
    fn rename(&self, from: &DavPath, to: &DavPath) -> io::Result<()>;

    /// Copies the file at `from` to `to`, replacing a file there.
    fn copy_file(&self, from: &DavPath, to: &DavPath) -> io::Result<()> {
        match self.read(from)? {
            Content::Bytes(b) => self.write(to, &b),
            Content::File { mut file, .. } => {
                let mut buf = Vec::new();
                io::Read::read_to_end(&mut file, &mut buf)?;
                self.write(to, &buf)
            }
        }
    }
}

impl<F: FileSystem + ?Sized> FileSystem for Arc<F> {
    fn metadata(&self, path: &DavPath) -> io::Result<Metadata> {
        (**self).metadata(path)
    }
    fn read_dir(&self, path: &DavPath) -> io::Result<Vec<String>> {
        (**self).read_dir(path)
    }
    fn read(&self, path: &DavPath) -> io::Result<Content> {
        (**self).read(path)
    }
    fn write(&self, path: &DavPath, data: &[u8]) -> io::Result<()> {
        (**self).write(path, data)
    }
    fn create_dir(&self, path: &DavPath) -> io::Result<()> {
        (**self).create_dir(path)
    }
    fn remove_file(&self, path: &DavPath) -> io::Result<()> {
        (**self).remove_file(path)
    }
    fn remove_dir(&self, path: &DavPath) -> io::Result<()> {
        (**self).remove_dir(path)
    }
    fn rename(&self, from: &DavPath, to: &DavPath) -> io::Result<()> {
        (**self).rename(from, to)
    }
    fn copy_file(&self, from: &DavPath, to: &DavPath) -> io::Result<()> {
        (**self).copy_file(from, to)
    }
}

// ---------------------------------------------------------------------------------------------
// LocalFs
// ---------------------------------------------------------------------------------------------

/// A directory on the local disk. Every path is resolved under the root, and a path whose
/// existing part leads outside it through a symbolic link is refused (`PermissionDenied`), so
/// links inside the tree that point out of it serve nothing.
#[derive(Debug)]
pub struct LocalFs {
    root: PathBuf,
}

impl LocalFs {
    /// Serves the directory `root`, which must exist.
    pub fn new(root: impl AsRef<Path>) -> io::Result<LocalFs> {
        let root = std::fs::canonicalize(root)?;
        if !root.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                "webdav root is not a directory",
            ));
        }
        Ok(LocalFs { root })
    }

    /// The directory served (canonical).
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The local path of `path`, checked to stay inside the root: its deepest existing
    /// ancestor (itself, when it exists) must canonicalize to a path under the root.
    fn resolve(&self, path: &DavPath) -> io::Result<PathBuf> {
        let mut p = self.root.clone();
        for seg in path.segments() {
            p.push(seg);
        }
        let mut probe = p.as_path();
        loop {
            match std::fs::canonicalize(probe) {
                Ok(c) => {
                    if c.starts_with(&self.root) {
                        return Ok(p);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "path leaves the webdav root",
                    ));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    // A dangling link is refused rather than written through.
                    if std::fs::symlink_metadata(probe).is_ok() {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "dangling link",
                        ));
                    }
                    match probe.parent() {
                        Some(up) if up.starts_with(&self.root) => probe = up,
                        _ => {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "path leaves the webdav root",
                            ));
                        }
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }
}

fn meta_of(m: &std::fs::Metadata) -> Metadata {
    let base = if m.is_dir() {
        Metadata::dir(m.modified().ok())
    } else {
        Metadata::file(m.len(), m.modified().ok())
    };
    base.with_created(m.created().ok())
}

impl FileSystem for LocalFs {
    fn metadata(&self, path: &DavPath) -> io::Result<Metadata> {
        let p = self.resolve(path)?;
        let m = std::fs::metadata(p)?;
        if !m.is_dir() && !m.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "not a regular file",
            ));
        }
        Ok(meta_of(&m))
    }

    fn read_dir(&self, path: &DavPath) -> io::Result<Vec<String>> {
        let p = self.resolve(path)?;
        let mut names = Vec::new();
        for ent in std::fs::read_dir(p)? {
            let ent = ent?;
            // Names that are not UTF-8 cannot be addressed and are left out.
            if let Ok(n) = ent.file_name().into_string() {
                names.push(n);
            }
        }
        Ok(names)
    }

    fn read(&self, path: &DavPath) -> io::Result<Content> {
        let p = self.resolve(path)?;
        let file = std::fs::File::open(p)?;
        let m = file.metadata()?;
        if !m.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::IsADirectory,
                "not a regular file",
            ));
        }
        Ok(Content::File { file, len: m.len() })
    }

    fn write(&self, path: &DavPath, data: &[u8]) -> io::Result<()> {
        let p = self.resolve(path)?;
        std::fs::write(p, data)
    }

    fn create_dir(&self, path: &DavPath) -> io::Result<()> {
        let p = self.resolve(path)?;
        std::fs::create_dir(p)
    }

    fn remove_file(&self, path: &DavPath) -> io::Result<()> {
        let p = self.resolve(path)?;
        std::fs::remove_file(p)
    }

    fn remove_dir(&self, path: &DavPath) -> io::Result<()> {
        let p = self.resolve(path)?;
        std::fs::remove_dir(p)
    }

    fn rename(&self, from: &DavPath, to: &DavPath) -> io::Result<()> {
        let a = self.resolve(from)?;
        let b = self.resolve(to)?;
        if std::fs::symlink_metadata(&b).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "destination exists",
            ));
        }
        std::fs::rename(a, b)
    }

    fn copy_file(&self, from: &DavPath, to: &DavPath) -> io::Result<()> {
        let a = self.resolve(from)?;
        let b = self.resolve(to)?;
        std::fs::copy(a, b).map(drop)
    }
}

// ---------------------------------------------------------------------------------------------
// MemFs
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct MemNode {
    dir: bool,
    data: Arc<Vec<u8>>,
    modified: SystemTime,
    created: SystemTime,
    version: u64,
}

#[derive(Debug)]
struct MemState {
    nodes: BTreeMap<String, MemNode>,
    used: u64,
    next_version: u64,
}

/// A tree held in memory, for tests and scratch space. An optional capacity bounds the bytes
/// its files hold; a write past it fails with `StorageFull` (507).
#[derive(Debug)]
pub struct MemFs {
    state: Mutex<MemState>,
    capacity: Option<u64>,
}

impl Default for MemFs {
    fn default() -> MemFs {
        MemFs::new()
    }
}

fn not_found() -> io::Error {
    io::Error::from(io::ErrorKind::NotFound)
}

impl MemFs {
    /// An empty tree without a capacity.
    pub fn new() -> MemFs {
        let now = SystemTime::now();
        let mut nodes = BTreeMap::new();
        nodes.insert(
            "/".to_owned(),
            MemNode {
                dir: true,
                data: Arc::default(),
                modified: now,
                created: now,
                version: 0,
            },
        );
        MemFs {
            state: Mutex::new(MemState {
                nodes,
                used: 0,
                next_version: 1,
            }),
            capacity: None,
        }
    }

    /// An empty tree whose files may hold at most `bytes` in all.
    pub fn with_capacity(bytes: u64) -> MemFs {
        MemFs {
            capacity: Some(bytes),
            ..MemFs::new()
        }
    }

    fn lock(&self) -> MutexGuard<'_, MemState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn put(&self, st: &mut MemState, key: &str, data: Arc<Vec<u8>>) -> io::Result<()> {
        let old = match st.nodes.get(key) {
            Some(n) if n.dir => return Err(io::Error::from(io::ErrorKind::IsADirectory)),
            Some(n) => n.data.len() as u64,
            None => 0,
        };
        let used = st.used - old + data.len() as u64;
        if self.capacity.is_some_and(|c| used > c) {
            return Err(io::Error::from(io::ErrorKind::StorageFull));
        }
        st.used = used;
        let now = SystemTime::now();
        let version = st.next_version;
        st.next_version += 1;
        let created = st.nodes.get(key).map_or(now, |n| n.created);
        st.nodes.insert(
            key.to_owned(),
            MemNode {
                dir: false,
                data,
                modified: now,
                created,
                version,
            },
        );
        Ok(())
    }
}

fn below(key: &str) -> String {
    if key == "/" {
        "/".to_owned()
    } else {
        format!("{key}/")
    }
}

impl FileSystem for MemFs {
    fn metadata(&self, path: &DavPath) -> io::Result<Metadata> {
        let st = self.lock();
        let n = st.nodes.get(path.as_str()).ok_or_else(not_found)?;
        let m = if n.dir {
            Metadata::dir(Some(n.modified))
        } else {
            Metadata::file(n.data.len() as u64, Some(n.modified)).with_etag(format!(
                "\"m{:x}-{:x}\"",
                n.version,
                n.data.len()
            ))
        };
        Ok(m.with_created(Some(n.created)))
    }

    fn read_dir(&self, path: &DavPath) -> io::Result<Vec<String>> {
        let st = self.lock();
        let n = st.nodes.get(path.as_str()).ok_or_else(not_found)?;
        if !n.dir {
            return Err(io::Error::from(io::ErrorKind::NotADirectory));
        }
        let pre = below(path.as_str());
        Ok(st
            .nodes
            .range(pre.clone()..)
            .take_while(|(k, _)| k.starts_with(&pre))
            .filter_map(|(k, _)| {
                let rest = &k[pre.len()..];
                (!rest.is_empty() && !rest.contains('/')).then(|| rest.to_owned())
            })
            .collect())
    }

    fn read(&self, path: &DavPath) -> io::Result<Content> {
        let st = self.lock();
        let n = st.nodes.get(path.as_str()).ok_or_else(not_found)?;
        if n.dir {
            return Err(io::Error::from(io::ErrorKind::IsADirectory));
        }
        Ok(Content::Bytes(n.data.clone()))
    }

    fn write(&self, path: &DavPath, data: &[u8]) -> io::Result<()> {
        let mut st = self.lock();
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::from(io::ErrorKind::IsADirectory))?;
        if !st.nodes.get(parent.as_str()).is_some_and(|n| n.dir) {
            return Err(not_found());
        }
        self.put(&mut st, path.as_str(), Arc::new(data.to_vec()))
    }

    fn create_dir(&self, path: &DavPath) -> io::Result<()> {
        let mut st = self.lock();
        if st.nodes.contains_key(path.as_str()) {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        let parent = path.parent().ok_or_else(not_found)?;
        if !st.nodes.get(parent.as_str()).is_some_and(|n| n.dir) {
            return Err(not_found());
        }
        let now = SystemTime::now();
        st.nodes.insert(
            path.as_str().to_owned(),
            MemNode {
                dir: true,
                data: Arc::default(),
                modified: now,
                created: now,
                version: 0,
            },
        );
        Ok(())
    }

    fn remove_file(&self, path: &DavPath) -> io::Result<()> {
        let mut st = self.lock();
        match st.nodes.get(path.as_str()) {
            None => return Err(not_found()),
            Some(n) if n.dir => return Err(io::Error::from(io::ErrorKind::IsADirectory)),
            Some(_) => {}
        }
        if let Some(n) = st.nodes.remove(path.as_str()) {
            st.used -= n.data.len() as u64;
        }
        Ok(())
    }

    fn remove_dir(&self, path: &DavPath) -> io::Result<()> {
        let mut st = self.lock();
        match st.nodes.get(path.as_str()) {
            None => return Err(not_found()),
            Some(n) if !n.dir => return Err(io::Error::from(io::ErrorKind::NotADirectory)),
            Some(_) => {}
        }
        if path.is_root() {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        let pre = below(path.as_str());
        if st
            .nodes
            .range(pre.clone()..)
            .next()
            .is_some_and(|(k, _)| k.starts_with(&pre))
        {
            return Err(io::Error::from(io::ErrorKind::DirectoryNotEmpty));
        }
        st.nodes.remove(path.as_str());
        Ok(())
    }

    fn rename(&self, from: &DavPath, to: &DavPath) -> io::Result<()> {
        let mut st = self.lock();
        if !st.nodes.contains_key(from.as_str()) {
            return Err(not_found());
        }
        if st.nodes.contains_key(to.as_str()) {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        if from.contains(to) {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let pre = below(from.as_str());
        let mut keys: Vec<String> = st
            .nodes
            .range(pre.clone()..)
            .take_while(|(k, _)| k.starts_with(&pre))
            .map(|(k, _)| k.clone())
            .collect();
        keys.push(from.as_str().to_owned());
        for k in keys {
            if let Some(n) = st.nodes.remove(&k) {
                let tail = &k[from.as_str().len()..];
                let nk = format!("{}{tail}", to.as_str());
                st.nodes.insert(nk, n);
            }
        }
        Ok(())
    }

    fn copy_file(&self, from: &DavPath, to: &DavPath) -> io::Result<()> {
        let mut st = self.lock();
        let n = st.nodes.get(from.as_str()).ok_or_else(not_found)?;
        if n.dir {
            return Err(io::Error::from(io::ErrorKind::IsADirectory));
        }
        let data = n.data.clone();
        self.put(&mut st, to.as_str(), data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> DavPath {
        DavPath::parse(s, "").unwrap()
    }

    fn exercise(fs: &dyn FileSystem) {
        fs.create_dir(&p("/d")).unwrap();
        fs.write(&p("/d/a"), b"hello").unwrap();
        fs.write(&p("/d/b"), b"").unwrap();
        fs.create_dir(&p("/d/sub")).unwrap();
        let mut names = fs.read_dir(&p("/d")).unwrap();
        names.sort();
        assert_eq!(names, ["a", "b", "sub"]);
        let m = fs.metadata(&p("/d/a")).unwrap();
        assert!(!m.is_dir);
        assert_eq!(m.len, 5);
        assert!(fs.metadata(&p("/d")).unwrap().is_dir);
        assert_eq!(
            fs.metadata(&p("/nope")).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        let e1 = fs.metadata(&p("/d/a")).unwrap().etag();
        fs.write(&p("/d/a"), b"hello world").unwrap();
        let e2 = fs.metadata(&p("/d/a")).unwrap().etag();
        assert_ne!(e1, e2);
        fs.copy_file(&p("/d/a"), &p("/d/c")).unwrap();
        assert_eq!(fs.metadata(&p("/d/c")).unwrap().len, 11);
        fs.rename(&p("/d"), &p("/e")).unwrap();
        assert!(fs.metadata(&p("/d")).is_err());
        assert!(fs.metadata(&p("/e/sub")).unwrap().is_dir);
        assert!(fs.remove_dir(&p("/e")).is_err());
        fs.remove_dir(&p("/e/sub")).unwrap();
        fs.remove_file(&p("/e/a")).unwrap();
        assert!(fs.metadata(&p("/e/a")).is_err());
        let body = match fs.read(&p("/e/c")).unwrap() {
            Content::Bytes(b) => b.to_vec(),
            Content::File { mut file, .. } => {
                let mut v = Vec::new();
                io::Read::read_to_end(&mut file, &mut v).unwrap();
                v
            }
        };
        assert_eq!(body, b"hello world");
    }

    #[test]
    fn mem_fs() {
        exercise(&MemFs::new());
    }

    #[test]
    fn mem_fs_capacity() {
        let fs = MemFs::with_capacity(10);
        fs.write(&p("/a"), b"12345").unwrap();
        fs.write(&p("/a"), b"1234567890").unwrap();
        assert_eq!(
            fs.write(&p("/b"), b"1").unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
        fs.remove_file(&p("/a")).unwrap();
        fs.write(&p("/b"), b"1").unwrap();
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("akio-webdav-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn local_fs() {
        let d = scratch("unit");
        exercise(&LocalFs::new(&d).unwrap());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn local_fs_refuses_links_out_of_the_root() {
        let d = scratch("links");
        let root = d.join("root");
        let outside = d.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret"), b"x").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("out")).unwrap();
        std::os::unix::fs::symlink(d.join("missing"), root.join("dangling")).unwrap();
        std::fs::create_dir(root.join("in")).unwrap();
        std::os::unix::fs::symlink(root.join("in"), root.join("inlink")).unwrap();
        let fs = LocalFs::new(&root).unwrap();
        let denied = io::ErrorKind::PermissionDenied;
        assert_eq!(fs.metadata(&p("/out")).unwrap_err().kind(), denied);
        assert_eq!(fs.metadata(&p("/out/secret")).unwrap_err().kind(), denied);
        assert_eq!(fs.read(&p("/out/secret")).unwrap_err().kind(), denied);
        assert_eq!(fs.write(&p("/out/new"), b"x").unwrap_err().kind(), denied);
        assert_eq!(fs.write(&p("/dangling"), b"x").unwrap_err().kind(), denied);
        assert!(!outside.join("new").exists());
        assert!(!d.join("missing").exists());
        // A link that stays inside works.
        fs.write(&p("/inlink/f"), b"ok").unwrap();
        assert_eq!(std::fs::read(root.join("in/f")).unwrap(), b"ok");
        let _ = std::fs::remove_dir_all(&d);
    }
}
