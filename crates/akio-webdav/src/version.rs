//! Versioning (RFC 3253's core): a file under version control keeps a linear history of
//! versions, each a copy of its content when it was checked in.
//!
//! A version is addressed as its resource's URL with `?version=N`. Contents are kept in
//! memory, or in files under the state directory when the server persists its state.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::SystemTime;

use crate::fs::Content;
use crate::path::DavPath;

/// One version of a history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Version {
    pub(crate) n: u32,
    pub(crate) created: SystemTime,
    pub(crate) len: u64,
    pub(crate) creator: Option<String>,
    pub(crate) comment: Option<String>,
}

/// The history of one version-controlled file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct History {
    pub(crate) id: u64,
    pub(crate) versions: Vec<Version>,
    /// The version checked out from, while checked out.
    pub(crate) checked_out: Option<u32>,
}

impl History {
    pub(crate) fn latest(&self) -> u32 {
        self.versions.last().map_or(0, |v| v.n)
    }

    pub(crate) fn get(&self, n: u32) -> Option<&Version> {
        self.versions.iter().find(|v| v.n == n)
    }
}

/// A history's id and a version number.
type VersionKey = (u64, u32);

#[derive(Debug)]
enum Contents {
    Mem(Mutex<HashMap<VersionKey, Arc<Vec<u8>>>>),
    Dir(PathBuf),
}

#[derive(Debug)]
pub(crate) struct VersionStore {
    map: Mutex<BTreeMap<DavPath, History>>,
    next_id: Mutex<u64>,
    contents: Contents,
}

impl Default for VersionStore {
    fn default() -> VersionStore {
        VersionStore {
            map: Mutex::default(),
            next_id: Mutex::new(1),
            contents: Contents::Mem(Mutex::default()),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl VersionStore {
    /// A store that keeps contents under `dir` (made if missing).
    pub(crate) fn on_disk(dir: PathBuf) -> io::Result<VersionStore> {
        std::fs::create_dir_all(&dir)?;
        Ok(VersionStore {
            contents: Contents::Dir(dir),
            ..VersionStore::default()
        })
    }

    pub(crate) fn get(&self, path: &DavPath) -> Option<History> {
        lock(&self.map).get(path).cloned()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        lock(&self.map).is_empty()
    }

    fn file(dir: &std::path::Path, id: u64, n: u32) -> PathBuf {
        dir.join(id.to_string()).join(n.to_string())
    }

    fn store(&self, id: u64, n: u32, content: Content) -> io::Result<u64> {
        match &self.contents {
            Contents::Mem(m) => {
                let data = match content {
                    Content::Bytes(b) => b,
                    Content::File { mut file, .. } => {
                        let mut v = Vec::new();
                        io::Read::read_to_end(&mut file, &mut v)?;
                        Arc::new(v)
                    }
                };
                let len = data.len() as u64;
                lock(m).insert((id, n), data);
                Ok(len)
            }
            Contents::Dir(d) => {
                let f = Self::file(d, id, n);
                if let Some(parent) = f.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let tmp = f.with_extension("tmp");
                let mut out = std::fs::File::create(&tmp)?;
                let len = match content {
                    Content::Bytes(b) => {
                        io::Write::write_all(&mut out, &b)?;
                        b.len() as u64
                    }
                    Content::File { mut file, .. } => io::copy(&mut file, &mut out)?,
                };
                drop(out);
                std::fs::rename(tmp, f)?;
                Ok(len)
            }
        }
    }

    /// The content of version `n` of history `id`.
    pub(crate) fn read(&self, id: u64, n: u32) -> io::Result<Content> {
        match &self.contents {
            Contents::Mem(m) => lock(m)
                .get(&(id, n))
                .cloned()
                .map(Content::Bytes)
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound)),
            Contents::Dir(d) => {
                let file = std::fs::File::open(Self::file(d, id, n))?;
                let len = file.metadata()?.len();
                Ok(Content::File { file, len })
            }
        }
    }

    /// Puts `path` under version control with `content` as version 1.
    pub(crate) fn start(
        &self,
        path: &DavPath,
        content: Content,
        creator: Option<&str>,
    ) -> io::Result<History> {
        let id = {
            let mut n = lock(&self.next_id);
            let id = *n;
            *n += 1;
            id
        };
        let len = self.store(id, 1, content)?;
        let h = History {
            id,
            versions: vec![Version {
                n: 1,
                created: SystemTime::now(),
                len,
                creator: creator.map(str::to_owned),
                comment: None,
            }],
            checked_out: None,
        };
        lock(&self.map).insert(path.clone(), h.clone());
        Ok(h)
    }

    /// Adds a version of `path` holding `content`; checks it in.
    pub(crate) fn add(
        &self,
        path: &DavPath,
        content: Content,
        creator: Option<&str>,
        comment: Option<String>,
    ) -> io::Result<u32> {
        let (id, n) = {
            let m = lock(&self.map);
            let h = m
                .get(path)
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
            (h.id, h.latest() + 1)
        };
        let len = self.store(id, n, content)?;
        let mut m = lock(&self.map);
        if let Some(h) = m.get_mut(path) {
            h.versions.push(Version {
                n,
                created: SystemTime::now(),
                len,
                creator: creator.map(str::to_owned),
                comment,
            });
            h.checked_out = None;
        }
        Ok(n)
    }

    pub(crate) fn set_checked_out(&self, path: &DavPath, from: Option<u32>) {
        if let Some(h) = lock(&self.map).get_mut(path) {
            h.checked_out = from;
        }
    }

    fn drop_contents(&self, id: u64) {
        match &self.contents {
            Contents::Mem(m) => lock(m).retain(|(i, _), _| *i != id),
            Contents::Dir(d) => {
                let _ = std::fs::remove_dir_all(d.join(id.to_string()));
            }
        }
    }

    pub(crate) fn remove_tree(&self, path: &DavPath) {
        let gone: Vec<u64> = {
            let mut m = lock(&self.map);
            let keys: Vec<DavPath> = m.keys().filter(|k| path.contains(k)).cloned().collect();
            keys.into_iter()
                .filter_map(|k| m.remove(&k).map(|h| h.id))
                .collect()
        };
        for id in gone {
            self.drop_contents(id);
        }
    }

    pub(crate) fn move_tree(&self, from: &DavPath, to: &DavPath) {
        let mut m = lock(&self.map);
        let keys: Vec<DavPath> = m.keys().filter(|k| from.contains(k)).cloned().collect();
        for k in keys {
            if let (Some(v), Some(nk)) = (m.remove(&k), from.rebase(&k, to)) {
                m.insert(nk, v);
            }
        }
    }

    pub(crate) fn snapshot(&self) -> (Vec<(DavPath, History)>, u64) {
        let m = lock(&self.map)
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        (m, *lock(&self.next_id))
    }

    pub(crate) fn restore(&self, histories: Vec<(DavPath, History)>, next_id: u64) {
        let mut m = lock(&self.map);
        for (k, v) in histories {
            m.insert(k, v);
        }
        let mut n = lock(&self.next_id);
        *n = (*n).max(next_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> DavPath {
        DavPath::parse(s, "").unwrap()
    }

    fn bytes(c: Content) -> Vec<u8> {
        match c {
            Content::Bytes(b) => b.to_vec(),
            Content::File { mut file, .. } => {
                let mut v = Vec::new();
                io::Read::read_to_end(&mut file, &mut v).unwrap();
                v
            }
        }
    }

    fn exercise(s: &VersionStore) {
        let h = s
            .start(
                &p("/f"),
                Content::Bytes(Arc::new(b"one".to_vec())),
                Some("ann"),
            )
            .unwrap();
        assert_eq!(h.latest(), 1);
        s.set_checked_out(&p("/f"), Some(1));
        let n = s
            .add(
                &p("/f"),
                Content::Bytes(Arc::new(b"two!".to_vec())),
                None,
                Some("c".into()),
            )
            .unwrap();
        assert_eq!(n, 2);
        let h = s.get(&p("/f")).unwrap();
        assert_eq!(h.checked_out, None);
        assert_eq!(h.get(2).unwrap().len, 4);
        assert_eq!(h.get(1).unwrap().creator.as_deref(), Some("ann"));
        assert_eq!(bytes(s.read(h.id, 1).unwrap()), b"one");
        assert_eq!(bytes(s.read(h.id, 2).unwrap()), b"two!");
        s.move_tree(&p("/f"), &p("/g"));
        assert!(s.get(&p("/f")).is_none());
        let id = s.get(&p("/g")).unwrap().id;
        s.remove_tree(&p("/"));
        assert!(s.is_empty());
        assert!(s.read(id, 1).is_err());
    }

    #[test]
    fn in_memory() {
        exercise(&VersionStore::default());
    }

    #[test]
    fn on_disk() {
        let d = std::env::temp_dir().join(format!("akio-webdav-ver-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        exercise(&VersionStore::on_disk(d.clone()).unwrap());
        let _ = std::fs::remove_dir_all(&d);
    }
}
