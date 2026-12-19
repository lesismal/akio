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

    /// A writer that streams a `PUT`'s body into the file at `path`: the file is replaced only
    /// when the writer is committed, and a writer dropped uncommitted leaves it as it was.
    /// `None` (the default) makes the server gather the body in memory and call
    /// [`write`](Self::write) at the end.
    fn create_writer(&self, path: &DavPath) -> io::Result<Option<Box<dyn FileWriter>>> {
        let _ = path;
        Ok(None)
    }

    /// The space the tree at `path` may use (RFC 4331's `quota-used-bytes` and
    /// `quota-available-bytes`); `None` (the default) when there is no such figure.
    fn quota(&self, path: &DavPath) -> io::Result<Option<Quota>> {
        let _ = path;
        Ok(None)
    }
}

/// The body of a `PUT` on its way into a file; see [`FileSystem::create_writer`].
pub trait FileWriter: Send {
    /// Appends `data`.
    fn write(&mut self, data: &[u8]) -> io::Result<()>;

    /// Puts what was written in place of the file's content, all at once.
    fn commit(self: Box<Self>) -> io::Result<()>;
}

/// Space used and left, in bytes (RFC 4331).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Quota {
    /// Bytes counted against the quota.
    pub used: u64,
    /// Bytes that may still be written, `None` when unbounded.
    pub available: Option<u64>,
}

impl Quota {
    /// `used` bytes used, `available` left.
    pub fn new(used: u64, available: Option<u64>) -> Quota {
        Quota { used, available }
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
    fn create_writer(&self, path: &DavPath) -> io::Result<Option<Box<dyn FileWriter>>> {
        (**self).create_writer(path)
    }
    fn quota(&self, path: &DavPath) -> io::Result<Option<Quota>> {
        (**self).quota(path)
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
    ///
    /// The root is canonical, so while no component below it is a symbolic link the path
    /// stays inside: one `lstat` per component of `path` shows that, where canonicalizing
    /// would read every component of the whole local path (`realpath`). A link found on the
    /// way sends the path through [`resolve_links`](Self::resolve_links).
    fn resolve(&self, path: &DavPath) -> io::Result<PathBuf> {
        let mut p = self.root.clone();
        let mut segments = path.segments().peekable();
        while let Some(seg) = segments.next() {
            let last = segments.peek().is_none();
            let dir = std::fs::read_dir(&p)?;
            let mut found = false;
            for entry in dir {
                let entry = entry?;
                if entry.file_name().as_os_str() == std::ffi::OsStr::new(seg) {
                    found = true;
                    break;
                }
            }
            if !found {
                let mut candidate = p.clone();
                candidate.push(seg);
                if last
                    && std::fs::symlink_metadata(&candidate)
                        .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
                {
                    // The caller is creating this final name; no stored entry can alias it.
                    return Ok(candidate);
                }
                // A case- or Unicode-folded file exists under a different spelling but is
                // not this DavPath. Do not let the filesystem resolve the alias below.
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "no such file or directory",
                ));
            }
            p.push(seg);
            match std::fs::symlink_metadata(&p) {
                Ok(m) if m.file_type().is_symlink() => return self.resolve_links(path),
                Ok(_) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(p)
    }

    /// [`resolve`](Self::resolve) for a path with a symbolic link in it: the deepest
    /// existing ancestor is canonicalized and must be under the root.
    fn resolve_links(&self, path: &DavPath) -> io::Result<PathBuf> {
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
                if !n.starts_with(TEMP_PREFIX) {
                    names.push(n);
                }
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

    fn create_writer(&self, path: &DavPath) -> io::Result<Option<Box<dyn FileWriter>>> {
        let target = self.resolve(path)?;
        let dir = target
            .parent()
            .ok_or_else(|| io::Error::from(io::ErrorKind::IsADirectory))?;
        let mut r = [0u8; 8];
        akio_crypto::rand::fill_random(&mut r)?;
        let name: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let temp = dir.join(format!("{TEMP_PREFIX}{name}"));
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        Ok(Some(Box::new(LocalWriter {
            file: Some(io::BufWriter::with_capacity(256 << 10, file)),
            temp,
            target,
        })))
    }

    fn quota(&self, path: &DavPath) -> io::Result<Option<Quota>> {
        let p = self.resolve(path)?;
        let s = akio_sys::fs::space(&p)?;
        Ok(Some(Quota::new(
            s.total.saturating_sub(s.free),
            Some(s.available),
        )))
    }
}

/// Names `LocalFs` gives the files a `PUT` streams into before they replace their target;
/// listings leave them out.
const TEMP_PREFIX: &str = ".~akio-put-";

struct LocalWriter {
    file: Option<io::BufWriter<std::fs::File>>,
    temp: PathBuf,
    target: PathBuf,
}

impl FileWriter for LocalWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<()> {
        match &mut self.file {
            Some(f) => io::Write::write_all(f, data),
            None => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
        }
    }

    fn commit(mut self: Box<Self>) -> io::Result<()> {
        let f = self
            .file
            .take()
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
        let f = f.into_inner().map_err(io::IntoInnerError::into_error)?;
        drop(f);
        std::fs::rename(&self.temp, &self.target)
    }
}

impl Drop for LocalWriter {
    fn drop(&mut self) {
        // Uncommitted (or failed): the partial file goes.
        if self.file.take().is_some() || self.temp.exists() {
            let _ = std::fs::remove_file(&self.temp);
        }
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
    shared: Arc<Mutex<MemState>>,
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
            shared: Arc::new(Mutex::new(MemState {
                nodes,
                used: 0,
                next_version: 1,
            })),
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
        self.shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn put(&self, st: &mut MemState, key: &str, data: Arc<Vec<u8>>) -> io::Result<()> {
        put_node(st, self.capacity, key, data)
    }
}

fn put_node(
    st: &mut MemState,
    capacity: Option<u64>,
    key: &str,
    data: Arc<Vec<u8>>,
) -> io::Result<()> {
    let old = match st.nodes.get(key) {
        Some(n) if n.dir => return Err(io::Error::from(io::ErrorKind::IsADirectory)),
        Some(n) => n.data.len() as u64,
        None => 0,
    };
    let used = st.used - old + data.len() as u64;
    if capacity.is_some_and(|c| used > c) {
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

    fn create_writer(&self, path: &DavPath) -> io::Result<Option<Box<dyn FileWriter>>> {
        Ok(Some(Box::new(MemWriter {
            fs: self.shared.clone(),
            capacity: self.capacity,
            path: path.clone(),
            buf: Vec::new(),
        })))
    }

    fn quota(&self, _path: &DavPath) -> io::Result<Option<Quota>> {
        let used = self.lock().used;
        Ok(Some(Quota::new(
            used,
            self.capacity.map(|c| c.saturating_sub(used)),
        )))
    }
}

struct MemWriter {
    fs: Arc<Mutex<MemState>>,
    capacity: Option<u64>,
    path: DavPath,
    buf: Vec<u8>,
}

impl FileWriter for MemWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<()> {
        if let Some(c) = self.capacity {
            let used = self
                .fs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .used;
            if used + (self.buf.len() + data.len()) as u64 > c {
                return Err(io::Error::from(io::ErrorKind::StorageFull));
            }
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }

    fn commit(self: Box<Self>) -> io::Result<()> {
        let mut st = self
            .fs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let parent = self
            .path
            .parent()
            .ok_or_else(|| io::Error::from(io::ErrorKind::IsADirectory))?;
        if !st.nodes.get(parent.as_str()).is_some_and(|n| n.dir) {
            return Err(not_found());
        }
        put_node(
            &mut st,
            self.capacity,
            self.path.as_str(),
            Arc::new(self.buf),
        )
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

    #[test]
    fn local_fs_requires_exact_directory_entry_names() {
        let d = scratch("exact");
        let fs = LocalFs::new(&d).unwrap();
        fs.write(&p("/Report.txt"), b"x").unwrap();
        assert_eq!(
            fs.metadata(&p("/report.txt")).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        let composed = p("/\u{00e9}.txt");
        let decomposed = p("/e\u{0301}.txt");
        fs.write(&composed, b"y").unwrap();
        assert_eq!(
            fs.metadata(&decomposed).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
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
        // Below a link, through missing parts, and a link deeper in the tree.
        assert_eq!(
            fs.write(&p("/out/sub/new"), b"x").unwrap_err().kind(),
            denied
        );
        std::os::unix::fs::symlink(&outside, root.join("in/deep")).unwrap();
        assert_eq!(
            fs.metadata(&p("/in/deep/secret")).unwrap_err().kind(),
            denied
        );
        assert_eq!(fs.read_dir(&p("/in/deep")).unwrap_err().kind(), denied);
        // A missing path, and one under a file.
        assert_eq!(
            fs.metadata(&p("/in/no/such")).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        std::fs::write(root.join("in/file"), b"x").unwrap();
        assert!(fs.metadata(&p("/in/file/below")).is_err());
        // A link that stays inside works.
        fs.write(&p("/inlink/f"), b"ok").unwrap();
        assert_eq!(std::fs::read(root.join("in/f")).unwrap(), b"ok");
        let _ = std::fs::remove_dir_all(&d);
    }
}
