//! Versioning state (RFC 3253): version histories and their versions, the version-controlled
//! resources that track them, working resources, workspaces, activities, and baselines of
//! version-controlled configurations.
//!
//! A history belongs to no path: version-controlled resources point at one (several, from
//! different workspaces, may share it), and it outlives them. Versions form a tree (a
//! version's predecessors), labelled within their history. Contents (of versions and working
//! resources) are kept in memory, or in files under the state directory when the server
//! persists its state.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::SystemTime;

use crate::fs::Content;
use crate::path::DavPath;

/// One version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Version {
    pub(crate) n: u32,
    pub(crate) created: SystemTime,
    /// The content's length (files); the number of bindings (collections).
    pub(crate) len: u64,
    pub(crate) creator: Option<String>,
    pub(crate) comment: Option<String>,
    /// Versions of the same history this one came from.
    pub(crate) preds: Vec<u32>,
    pub(crate) labels: Vec<String>,
    /// The activity it was made in.
    pub(crate) activity: Option<String>,
    /// A collection's version: its version-controlled members, by name, and their histories.
    pub(crate) members: Option<Vec<(String, u64)>>,
}

/// A version history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct History {
    pub(crate) id: u64,
    pub(crate) collection: bool,
    pub(crate) versions: Vec<Version>,
}

impl History {
    pub(crate) fn latest(&self) -> u32 {
        self.versions.last().map_or(0, |v| v.n)
    }

    pub(crate) fn get(&self, n: u32) -> Option<&Version> {
        self.versions.iter().find(|v| v.n == n)
    }

    fn get_mut(&mut self, n: u32) -> Option<&mut Version> {
        self.versions.iter_mut().find(|v| v.n == n)
    }

    /// The versions made from `n`.
    pub(crate) fn successors(&self, n: u32) -> Vec<u32> {
        self.versions
            .iter()
            .filter(|v| v.preds.contains(&n))
            .map(|v| v.n)
            .collect()
    }

    /// Whether `a` is `b` or one of the versions `b` descends from.
    pub(crate) fn is_ancestor(&self, a: u32, b: u32) -> bool {
        let mut seen = BTreeSet::new();
        let mut todo = vec![b];
        while let Some(x) = todo.pop() {
            if x == a {
                return true;
            }
            if seen.insert(x) {
                if let Some(v) = self.get(x) {
                    todo.extend(v.preds.iter().copied());
                }
            }
        }
        false
    }

    pub(crate) fn by_label(&self, label: &str) -> Option<u32> {
        self.versions
            .iter()
            .find(|v| v.labels.iter().any(|l| l == label))
            .map(|v| v.n)
    }
}

/// A version-controlled resource: the history it tracks and its state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Vcr {
    pub(crate) history: u64,
    pub(crate) checked_in: u32,
    /// The version checked out from, while checked out.
    pub(crate) checked_out: Option<u32>,
    /// Versions a MERGE left to be merged in at the next checkin.
    pub(crate) merge_set: Vec<u32>,
    /// The activity of the checkout.
    pub(crate) activity: Option<String>,
}

/// A working resource: a checked-out copy of a version at a URL of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Working {
    pub(crate) id: u64,
    pub(crate) history: u64,
    pub(crate) base: u32,
    pub(crate) activity: Option<String>,
    pub(crate) created: SystemTime,
}

/// An activity: a set of changes made together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Activity {
    pub(crate) created: SystemTime,
    pub(crate) creator: Option<String>,
}

/// A baseline: the versions selected under a configuration's root when it was checked in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Baseline {
    pub(crate) n: u32,
    pub(crate) created: SystemTime,
    /// Path below the root (`/` for the root itself) → (history, version).
    pub(crate) entries: Vec<(DavPath, u64, u32)>,
}

/// A version-controlled configuration: the baselines of a collection's tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Vcc {
    pub(crate) id: u64,
    pub(crate) root: DavPath,
    pub(crate) checked_out: bool,
    pub(crate) baselines: Vec<Baseline>,
}

impl Vcc {
    pub(crate) fn latest(&self) -> u32 {
        self.baselines.last().map_or(0, |b| b.n)
    }

    pub(crate) fn get(&self, n: u32) -> Option<&Baseline> {
        self.baselines.iter().find(|b| b.n == n)
    }
}

/// Everything but contents.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Model {
    pub(crate) histories: BTreeMap<u64, History>,
    pub(crate) vcrs: BTreeMap<DavPath, Vcr>,
    pub(crate) working: BTreeMap<u64, Working>,
    pub(crate) workspaces: BTreeSet<DavPath>,
    pub(crate) activities: BTreeMap<String, Activity>,
    pub(crate) vccs: BTreeMap<u64, Vcc>,
    pub(crate) next_id: u64,
}

impl Model {
    fn id(&mut self) -> u64 {
        self.next_id = self.next_id.max(1);
        let id = self.next_id;
        self.next_id += 1;
        id
    }
}

/// Where contents live: a version's, or a working resource's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Key {
    Version(u64, u32),
    Working(u64),
}

#[derive(Debug)]
enum Contents {
    Mem(Mutex<HashMap<Key, Arc<Vec<u8>>>>),
    Dir(PathBuf),
}

#[derive(Debug)]
pub(crate) struct VersionStore {
    model: Mutex<Model>,
    contents: Contents,
}

impl Default for VersionStore {
    fn default() -> VersionStore {
        VersionStore {
            model: Mutex::new(Model {
                next_id: 1,
                ..Model::default()
            }),
            contents: Contents::Mem(Mutex::default()),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The most versions one history may keep.
const MAX_VERSIONS_PER_HISTORY: usize = 1024;
/// The most version histories kept at once.
pub(crate) const MAX_HISTORIES: usize = 4096;
/// The most working resources kept at once.
pub(crate) const MAX_WORKING: usize = 1024;
/// The most labels on one version.
pub(crate) const MAX_LABELS_PER_VERSION: usize = 64;
/// The most labels across all versions of one history.
pub(crate) const MAX_LABELS_PER_HISTORY: usize = 256;
/// The longest label string accepted (bytes).
pub(crate) const MAX_LABEL_LEN: usize = 256;
/// The most version-controlled configurations kept at once.
pub(crate) const MAX_VCCS: usize = 256;
/// The most baselines kept per version-controlled configuration.
pub(crate) const MAX_BASELINES_PER_VCC: usize = 256;
/// The most baseline entries kept across all configurations.
pub(crate) const MAX_BASELINE_ENTRIES_TOTAL: usize = 65_536;
/// The most activities kept at once.
pub(crate) const MAX_ACTIVITIES: usize = 1024;
/// The longest activity name accepted (bytes).
pub(crate) const MAX_ACTIVITY_NAME_LEN: usize = 256;
/// The longest `DAV:comment` a version may keep (bytes). A CHECKIN takes the comment
/// from the resource's dead properties and stores it on the version; bounding each
/// one keeps a version's metadata from growing without a limit of its own (audit
/// finding X-1ebcf60a52).
pub(crate) const MAX_COMMENT_LEN: usize = 4096;
/// The most bytes all retained version and working contents may take.
const MAX_RETAINED_BYTES: u64 = 64 << 20;
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn storage_full() -> io::Error {
    io::Error::new(io::ErrorKind::StorageFull, "version store is full")
}

fn content_len(content: &Content) -> u64 {
    match content {
        Content::Bytes(b) => b.len() as u64,
        Content::File { len, .. } => *len,
    }
}

fn nf() -> io::Error {
    io::Error::from(io::ErrorKind::NotFound)
}

/// Reads a whole content into memory.
pub(crate) fn bytes_of(c: Content) -> io::Result<Vec<u8>> {
    match c {
        Content::Bytes(b) => Ok(b.to_vec()),
        Content::File { mut file, .. } => {
            let mut v = Vec::new();
            io::Read::read_to_end(&mut file, &mut v)?;
            Ok(v)
        }
    }
}

/// A version to add: its content (a file's) or members (a collection's), where it came
/// from, and who made it.
#[derive(Debug, Default)]
pub(crate) struct NewVersion {
    pub(crate) content: Option<Content>,
    pub(crate) members: Option<Vec<(String, u64)>>,
    pub(crate) preds: Vec<u32>,
    pub(crate) creator: Option<String>,
    pub(crate) comment: Option<String>,
    pub(crate) activity: Option<String>,
}

/// What LABEL does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LabelOp {
    Add,
    Set,
    Remove,
}

/// Why a LABEL change failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LabelError {
    Precondition(&'static str),
    StorageFull,
}

/// Outcome of creating an activity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ActivityCreate {
    Created,
    Exists,
    StorageFull,
}

/// Outcome of deleting an activity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RemoveActivity {
    Removed,
    InUse,
    NotFound,
}

/// Why binding a materialized VCR failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BindError {
    NotFound,
    WorkspaceClash,
}

/// Why creating a working resource failed.
#[derive(Debug)]
pub(crate) enum WorkingError {
    NotFound,
    MustBeActivity,
    Io(io::Error),
}

/// Why checking out a VCR failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CheckoutError {
    NotFound,
    AlreadyCheckedOut,
    MustBeActivity,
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

    /// Runs `f` with the model.
    pub(crate) fn with<R>(&self, f: impl FnOnce(&mut Model) -> R) -> R {
        f(&mut lock(&self.model))
    }

    /// A copy of the model.
    pub(crate) fn model(&self) -> Model {
        lock(&self.model).clone()
    }

    pub(crate) fn restore(&self, m: Model) {
        let mut cur = lock(&self.model);
        let next = cur.next_id.max(m.next_id);
        *cur = m;
        cur.next_id = next;
    }

    pub(crate) fn vcr(&self, path: &DavPath) -> Option<Vcr> {
        lock(&self.model).vcrs.get(path).cloned()
    }

    /// The VCR paths that track history `id` (more than one after a copy).
    pub(crate) fn vcr_paths(&self, id: u64) -> Vec<DavPath> {
        lock(&self.model)
            .vcrs
            .iter()
            .filter(|(_, v)| v.history == id)
            .map(|(p, _)| p.clone())
            .collect()
    }

    pub(crate) fn history(&self, id: u64) -> Option<History> {
        lock(&self.model).histories.get(&id).cloned()
    }

    /// The VCR at `path` and its history.
    pub(crate) fn of(&self, path: &DavPath) -> Option<(Vcr, History)> {
        let m = lock(&self.model);
        let v = m.vcrs.get(path)?.clone();
        let h = m.histories.get(&v.history)?.clone();
        Some((v, h))
    }

    fn file(dir: &std::path::Path, key: Key) -> PathBuf {
        match key {
            Key::Version(h, n) => dir.join(h.to_string()).join(n.to_string()),
            Key::Working(w) => dir.join("working").join(w.to_string()),
        }
    }

    /// Stores `content` under `key`; its length.
    pub(crate) fn put(&self, key: Key, content: Content) -> io::Result<u64> {
        match &self.contents {
            Contents::Mem(m) => {
                let data = match content {
                    Content::Bytes(b) => b,
                    other => Arc::new(bytes_of(other)?),
                };
                let len = data.len() as u64;
                lock(m).insert(key, data);
                Ok(len)
            }
            Contents::Dir(d) => {
                let f = Self::file(d, key);
                if let Some(parent) = f.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let tmp = f.with_extension(format!(
                    "tmp-{}-{}",
                    std::process::id(),
                    TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
                ));
                let mut out = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp)?;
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

    pub(crate) fn read(&self, key: Key) -> io::Result<Content> {
        match &self.contents {
            Contents::Mem(m) => lock(m)
                .get(&key)
                .cloned()
                .map(Content::Bytes)
                .ok_or_else(nf),
            Contents::Dir(d) => {
                let file = std::fs::File::open(Self::file(d, key))?;
                let len = file.metadata()?.len();
                Ok(Content::File { file, len })
            }
        }
    }

    pub(crate) fn drop_content(&self, key: Key) {
        match &self.contents {
            Contents::Mem(m) => {
                lock(m).remove(&key);
            }
            Contents::Dir(d) => {
                let _ = std::fs::remove_file(Self::file(d, key));
            }
        }
    }

    fn stored_len(&self, key: Key) -> u64 {
        match &self.contents {
            Contents::Mem(m) => lock(m).get(&key).map_or(0, |v| v.len() as u64),
            Contents::Dir(d) => std::fs::metadata(Self::file(d, key)).map_or(0, |m| m.len()),
        }
    }

    /// The bytes retained by all version and working contents.
    fn retained_bytes(&self, m: &Model) -> u64 {
        let mut total = 0u64;
        for hist in m.histories.values() {
            for v in &hist.versions {
                total = total.saturating_add(v.len);
                // Version comments count against the retained budget too (X-1ebcf60a52).
                if let Some(c) = &v.comment {
                    total = total.saturating_add(c.len() as u64);
                }
            }
        }
        for id in m.working.keys() {
            total = total.saturating_add(self.stored_len(Key::Working(*id)));
        }
        total
    }

    fn has_room(&self, m: &Model, extra: u64) -> bool {
        self.retained_bytes(m).saturating_add(extra) <= MAX_RETAINED_BYTES
    }

    /// Whether any VCR, working resource, baseline or collection version still names `h`.
    fn history_referenced(m: &Model, h: u64) -> bool {
        m.vcrs.values().any(|v| v.history == h)
            || m.working.values().any(|w| w.history == h)
            || m.vccs.values().any(|v| {
                v.baselines
                    .iter()
                    .any(|b| b.entries.iter().any(|(_, bh, _)| *bh == h))
            })
            || m.histories.iter().any(|(id, hist)| {
                *id != h
                    && hist.versions.iter().any(|v| {
                        v.members
                            .as_ref()
                            .is_some_and(|ms| ms.iter().any(|(_, mh)| *mh == h))
                    })
            })
    }

    fn take_unreferenced_histories(m: &mut Model) -> Vec<(u64, History)> {
        let mut gone = Vec::new();
        loop {
            let ids: Vec<u64> = m
                .histories
                .keys()
                .copied()
                .filter(|h| !Self::history_referenced(m, *h))
                .collect();
            if ids.is_empty() {
                break;
            }
            for h in ids {
                if let Some(hist) = m.histories.remove(&h) {
                    gone.push((h, hist));
                }
            }
        }
        gone
    }

    /// Puts `path` under version control: a new history whose version 1 holds `content`
    /// (a file) or `members` (a collection).
    pub(crate) fn start(
        &self,
        path: &DavPath,
        content: Option<Content>,
        members: Option<Vec<(String, u64)>>,
        creator: Option<&str>,
    ) -> io::Result<u64> {
        let mut m = lock(&self.model);
        if m.histories.len() >= MAX_HISTORIES {
            return Err(storage_full());
        }
        let id = m.id();
        let new_bytes = match (&content, &members) {
            (Some(c), _) => content_len(c),
            (None, Some(ms)) => ms.len() as u64,
            (None, None) => 0,
        };
        if !self.has_room(&m, new_bytes) {
            return Err(storage_full());
        }
        let len = match content {
            Some(c) => self.put(Key::Version(id, 1), c)?,
            None => members.as_ref().map_or(0, |m| m.len() as u64),
        };
        m.histories.insert(
            id,
            History {
                id,
                collection: members.is_some(),
                versions: vec![Version {
                    n: 1,
                    created: SystemTime::now(),
                    len,
                    creator: creator.map(str::to_owned),
                    comment: None,
                    preds: Vec::new(),
                    labels: Vec::new(),
                    activity: None,
                    members,
                }],
            },
        );
        m.vcrs.insert(
            path.clone(),
            Vcr {
                history: id,
                checked_in: 1,
                checked_out: None,
                merge_set: Vec::new(),
                activity: None,
            },
        );
        Ok(id)
    }

    /// Adds a version to history `h`.
    pub(crate) fn add(&self, h: u64, v: NewVersion) -> io::Result<u32> {
        let NewVersion {
            content,
            members,
            preds,
            creator,
            comment,
            activity,
        } = v;
        if comment.as_ref().is_some_and(|c| c.len() > MAX_COMMENT_LEN) {
            return Err(storage_full());
        }
        let mut m = lock(&self.model);
        let n = {
            let hist = m.histories.get(&h).ok_or_else(nf)?;
            if hist.versions.len() >= MAX_VERSIONS_PER_HISTORY {
                return Err(storage_full());
            }
            hist.latest().checked_add(1).ok_or_else(storage_full)?
        };
        let new_bytes = match (&content, &members) {
            (Some(c), _) => content_len(c),
            (None, Some(ms)) => ms.len() as u64,
            (None, None) => 0,
        } + comment.as_ref().map_or(0, |s| s.len() as u64);
        if !self.has_room(&m, new_bytes) {
            return Err(storage_full());
        }
        let len = match content {
            Some(c) => self.put(Key::Version(h, n), c)?,
            None => members.as_ref().map_or(0, |m| m.len() as u64),
        };
        let hist = m.histories.get_mut(&h).ok_or_else(nf)?;
        if hist.versions.iter().any(|v| v.n == n) {
            return Err(storage_full());
        }
        hist.versions.push(Version {
            n,
            created: SystemTime::now(),
            len,
            creator,
            comment,
            preds,
            labels: Vec::new(),
            activity,
            members,
        });
        Ok(n)
    }

    /// Changes the VCR at `path`; `false` when there is none.
    pub(crate) fn update_vcr(&self, path: &DavPath, f: impl FnOnce(&mut Vcr)) -> bool {
        match lock(&self.model).vcrs.get_mut(path) {
            Some(v) => {
                f(v);
                true
            }
            None => false,
        }
    }

    /// Binds `path` to version `n` of history `h` if that version still exists, in one lock
    /// with the history check; returns whether a new VCR binding was created.
    pub(crate) fn bind_materialized_vcr(&self, path: &DavPath, h: u64, n: u32) -> Option<bool> {
        let mut m = lock(&self.model);
        Self::bind_vcr_in(&mut m, path, h, n)
    }

    /// Atomically checks that no other VCR in the same workspace already tracks history `h`
    /// and binds `path` to version `n` of `h` under the model lock.
    pub(crate) fn bind_materialized_vcr_unique(
        &self,
        path: &DavPath,
        h: u64,
        n: u32,
    ) -> Result<bool, BindError> {
        let mut m = lock(&self.model);
        if m.histories.get(&h).and_then(|hist| hist.get(n)).is_none() {
            return Err(BindError::NotFound);
        }
        let ws = Self::workspace_of_in(&m, path);
        let clash = m
            .vcrs
            .iter()
            .any(|(p, v)| p != path && v.history == h && Self::workspace_of_in(&m, p) == ws);
        if clash {
            return Err(BindError::WorkspaceClash);
        }
        Self::bind_vcr_in(&mut m, path, h, n).ok_or(BindError::NotFound)
    }

    fn bind_vcr_in(m: &mut Model, path: &DavPath, h: u64, n: u32) -> Option<bool> {
        m.histories.get(&h)?.get(n)?;
        let was_new = !m.vcrs.contains_key(path);
        if m.vcrs.get(path).is_some_and(|v| v.history == h) {
            if let Some(v) = m.vcrs.get_mut(path) {
                v.checked_in = n;
            }
        } else {
            m.vcrs.insert(
                path.clone(),
                Vcr {
                    history: h,
                    checked_in: n,
                    checked_out: None,
                    merge_set: Vec::new(),
                    activity: None,
                },
            );
        }
        Some(was_new)
    }

    /// Checks out the VCR at `path` under the model lock, verifying that it is checked in
    /// and that any requested `activity` still exists.
    pub(crate) fn checkout_vcr(
        &self,
        path: &DavPath,
        activity: Option<String>,
    ) -> Result<(), CheckoutError> {
        let mut m = lock(&self.model);
        if let Some(a) = &activity {
            if !m.activities.contains_key(a) {
                return Err(CheckoutError::MustBeActivity);
            }
        }
        let Some(v) = m.vcrs.get_mut(path) else {
            return Err(CheckoutError::NotFound);
        };
        if v.checked_out.is_some() {
            return Err(CheckoutError::AlreadyCheckedOut);
        }
        v.checked_out = Some(v.checked_in);
        v.activity = activity;
        Ok(())
    }

    /// Adds, sets or removes `label` on version `n` of `h`.
    pub(crate) fn label(&self, h: u64, n: u32, op: LabelOp, label: &str) -> Result<(), LabelError> {
        let mut m = lock(&self.model);
        let hist = m
            .histories
            .get_mut(&h)
            .ok_or(LabelError::Precondition("label-must-exist"))?;
        if hist.get(n).is_none() {
            return Err(LabelError::Precondition("label-must-exist"));
        }
        let holder = hist.by_label(label);
        match op {
            LabelOp::Add if holder.is_some() => {
                return Err(LabelError::Precondition("must-be-new-label"));
            }
            LabelOp::Add => {
                if label.len() > MAX_LABEL_LEN {
                    return Err(LabelError::StorageFull);
                }
                let total: usize = hist.versions.iter().map(|v| v.labels.len()).sum();
                if total >= MAX_LABELS_PER_HISTORY
                    || hist
                        .get(n)
                        .is_some_and(|v| v.labels.len() >= MAX_LABELS_PER_VERSION)
                {
                    return Err(LabelError::StorageFull);
                }
            }
            LabelOp::Set => {
                if label.len() > MAX_LABEL_LEN {
                    return Err(LabelError::StorageFull);
                }
                if holder != Some(n) {
                    if holder.is_none() {
                        let total: usize = hist.versions.iter().map(|v| v.labels.len()).sum();
                        if total >= MAX_LABELS_PER_HISTORY {
                            return Err(LabelError::StorageFull);
                        }
                    }
                    if hist
                        .get(n)
                        .is_some_and(|v| v.labels.len() >= MAX_LABELS_PER_VERSION)
                    {
                        return Err(LabelError::StorageFull);
                    }
                }
                if let Some(o) = holder {
                    if let Some(v) = hist.get_mut(o) {
                        v.labels.retain(|l| l != label);
                    }
                }
            }
            LabelOp::Remove => {
                if holder != Some(n) {
                    return Err(LabelError::Precondition("label-must-exist"));
                }
                if let Some(v) = hist.get_mut(n) {
                    v.labels.retain(|l| l != label);
                }
                return Ok(());
            }
        }
        if let Some(v) = hist.get_mut(n) {
            v.labels.push(label.to_owned());
        }
        Ok(())
    }

    /// Creates a new activity under the count and name-length bounds.
    pub(crate) fn add_activity(&self, name: String, creator: Option<String>) -> ActivityCreate {
        let mut m = lock(&self.model);
        if m.activities.contains_key(&name) {
            return ActivityCreate::Exists;
        }
        if name.len() > MAX_ACTIVITY_NAME_LEN || m.activities.len() >= MAX_ACTIVITIES {
            return ActivityCreate::StorageFull;
        }
        m.activities.insert(
            name,
            Activity {
                created: SystemTime::now(),
                creator,
            },
        );
        ActivityCreate::Created
    }

    /// Removes activity `name` under the model lock when no VCR, working resource or version
    /// still references it.
    pub(crate) fn remove_activity(&self, name: &str) -> RemoveActivity {
        let mut m = lock(&self.model);
        if !m.activities.contains_key(name) {
            return RemoveActivity::NotFound;
        }
        let in_use = m.vcrs.values().any(|v| v.activity.as_deref() == Some(name))
            || m.working
                .values()
                .any(|w| w.activity.as_deref() == Some(name))
            || m.histories.values().any(|hist| {
                hist.versions
                    .iter()
                    .any(|v| v.activity.as_deref() == Some(name))
            });
        if in_use {
            return RemoveActivity::InUse;
        }
        m.activities.remove(name);
        RemoveActivity::Removed
    }

    /// A working resource from version `n` of `h`, holding `content`. Validates that any
    /// requested `activity` still exists under the same lock.
    pub(crate) fn new_working(
        &self,
        h: u64,
        n: u32,
        content: Option<Content>,
        activity: Option<String>,
    ) -> Result<u64, WorkingError> {
        let mut m = lock(&self.model);
        if m.histories.get(&h).and_then(|hist| hist.get(n)).is_none() {
            return Err(WorkingError::NotFound);
        }
        if let Some(a) = &activity {
            if !m.activities.contains_key(a) {
                return Err(WorkingError::MustBeActivity);
            }
        }
        if m.working.len() >= MAX_WORKING {
            return Err(WorkingError::Io(storage_full()));
        }
        let new_bytes = content.as_ref().map_or(0, content_len);
        if !self.has_room(&m, new_bytes) {
            return Err(WorkingError::Io(storage_full()));
        }
        let id = m.id();
        if let Some(c) = content {
            self.put(Key::Working(id), c).map_err(WorkingError::Io)?;
        }
        m.working.insert(
            id,
            Working {
                id,
                history: h,
                base: n,
                activity,
                created: SystemTime::now(),
            },
        );
        Ok(id)
    }

    /// Replaces a working resource's content under the same retained-byte bound as versions.
    pub(crate) fn put_working(&self, id: u64, content: Content) -> io::Result<u64> {
        let m = lock(&self.model);
        if !m.working.contains_key(&id) {
            return Err(nf());
        }
        let old = self.stored_len(Key::Working(id));
        let new = content_len(&content);
        if self
            .retained_bytes(&m)
            .saturating_sub(old)
            .saturating_add(new)
            > MAX_RETAINED_BYTES
        {
            return Err(storage_full());
        }
        self.put(Key::Working(id), content)
    }

    pub(crate) fn working(&self, id: u64) -> Option<Working> {
        lock(&self.model).working.get(&id).cloned()
    }

    pub(crate) fn remove_working(&self, id: u64) {
        let gone = {
            let mut m = lock(&self.model);
            m.working.remove(&id);
            Self::take_unreferenced_histories(&mut m)
        };
        self.drop_content(Key::Working(id));
        for (h, hist) in gone {
            for v in hist.versions {
                self.drop_content(Key::Version(h, v.n));
            }
        }
    }

    /// Removes a working resource but keeps its history, as a CHECKIN just added a version to
    /// it and returns that version's URL.
    pub(crate) fn remove_working_keep_history(&self, id: u64) {
        lock(&self.model).working.remove(&id);
        self.drop_content(Key::Working(id));
    }

    /// Removes history `h` with its versions' contents; `false` when a VCR, working resource,
    /// configuration baseline or collection version still uses it.
    pub(crate) fn remove_history(&self, h: u64) -> bool {
        let gone = {
            let mut m = lock(&self.model);
            if Self::history_referenced(&m, h) {
                return false;
            }
            m.histories.remove(&h)
        };
        if let Some(hist) = gone {
            for v in hist.versions {
                self.drop_content(Key::Version(h, v.n));
            }
        }
        true
    }

    /// VCRs, workspaces and configurations at or below `path` are gone, together with any
    /// version histories nothing refers to anymore.
    pub(crate) fn remove_tree(&self, path: &DavPath) {
        let gone = {
            let mut m = lock(&self.model);
            m.vcrs.retain(|k, _| !path.contains(k));
            m.workspaces.retain(|k| !path.contains(k));
            m.vccs.retain(|_, v| !path.contains(&v.root));
            Self::take_unreferenced_histories(&mut m)
        };
        for (h, hist) in gone {
            for v in hist.versions {
                self.drop_content(Key::Version(h, v.n));
            }
        }
    }

    pub(crate) fn move_tree(&self, from: &DavPath, to: &DavPath) {
        let mut m = lock(&self.model);
        let keys: Vec<DavPath> = m
            .vcrs
            .keys()
            .filter(|k| from.contains(k))
            .cloned()
            .collect();
        for k in keys {
            if let (Some(v), Some(nk)) = (m.vcrs.remove(&k), from.rebase(&k, to)) {
                m.vcrs.insert(nk, v);
            }
        }
        let ws: Vec<DavPath> = m
            .workspaces
            .iter()
            .filter(|k| from.contains(k))
            .cloned()
            .collect();
        for k in ws {
            m.workspaces.remove(&k);
            if let Some(nk) = from.rebase(&k, to) {
                m.workspaces.insert(nk);
            }
        }
        for v in m.vccs.values_mut() {
            if let Some(nr) = from.rebase(&v.root, to) {
                v.root = nr;
            }
        }
    }

    fn workspace_of_in(m: &Model, path: &DavPath) -> Option<DavPath> {
        let mut at = Some(path.clone());
        while let Some(p) = at {
            if m.workspaces.contains(&p) {
                return Some(p);
            }
            at = p.parent();
        }
        None
    }

    /// The workspace `path` lies in: the nearest workspace at or above it.
    pub(crate) fn workspace_of(&self, path: &DavPath) -> Option<DavPath> {
        let m = lock(&self.model);
        Self::workspace_of_in(&m, path)
    }

    pub(crate) fn vcc_of_root(&self, root: &DavPath) -> Option<Vcc> {
        lock(&self.model)
            .vccs
            .values()
            .find(|v| v.root == *root)
            .cloned()
    }

    pub(crate) fn vcc(&self, id: u64) -> Option<Vcc> {
        lock(&self.model).vccs.get(&id).cloned()
    }

    fn baseline_entries_total(m: &Model) -> usize {
        m.vccs
            .values()
            .flat_map(|v| &v.baselines)
            .fold(0usize, |acc, b| acc.saturating_add(b.entries.len()))
    }

    /// A configuration for the tree at `root`, with baseline 1 recorded now.
    pub(crate) fn new_vcc(&self, root: &DavPath) -> io::Result<u64> {
        let mut m = lock(&self.model);
        if m.vccs.len() >= MAX_VCCS {
            return Err(storage_full());
        }
        let entries = Self::select(&m, root);
        if Self::baseline_entries_total(&m).saturating_add(entries.len())
            > MAX_BASELINE_ENTRIES_TOTAL
        {
            return Err(storage_full());
        }
        let id = m.id();
        m.vccs.insert(
            id,
            Vcc {
                id,
                root: root.clone(),
                checked_out: false,
                baselines: vec![Baseline {
                    n: 1,
                    created: SystemTime::now(),
                    entries,
                }],
            },
        );
        Ok(id)
    }

    /// The versions selected under `root` now: each VCR's checked-in version.
    fn select(m: &Model, root: &DavPath) -> Vec<(DavPath, u64, u32)> {
        m.vcrs
            .iter()
            .filter(|(k, _)| root.contains(k))
            .filter_map(|(k, v)| {
                let rel = root.rebase(k, &DavPath::root())?;
                Some((rel, v.history, v.checked_in))
            })
            .collect()
    }

    /// Records a new baseline of configuration `id`; its number.
    pub(crate) fn add_baseline(&self, id: u64) -> io::Result<u32> {
        let mut m = lock(&self.model);
        let root = {
            let vcc = m.vccs.get(&id).ok_or_else(nf)?;
            if vcc.baselines.len() >= MAX_BASELINES_PER_VCC {
                return Err(storage_full());
            }
            vcc.root.clone()
        };
        let entries = Self::select(&m, &root);
        if Self::baseline_entries_total(&m).saturating_add(entries.len())
            > MAX_BASELINE_ENTRIES_TOTAL
        {
            return Err(storage_full());
        }
        let vcc = m.vccs.get_mut(&id).ok_or_else(nf)?;
        let n = vcc.latest().checked_add(1).ok_or_else(storage_full)?;
        vcc.baselines.push(Baseline {
            n,
            created: SystemTime::now(),
            entries,
        });
        vcc.checked_out = false;
        Ok(n)
    }

    pub(crate) fn set_vcc_checked_out(&self, id: u64, on: bool) -> bool {
        match lock(&self.model).vccs.get_mut(&id) {
            Some(v) => {
                v.checked_out = on;
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> DavPath {
        DavPath::parse(s, "").unwrap()
    }

    fn b(s: &[u8]) -> Option<Content> {
        Some(Content::Bytes(Arc::new(s.to_vec())))
    }

    fn exercise(s: &VersionStore) {
        let h = s.start(&p("/f"), b(b"one"), None, Some("ann")).unwrap();
        let nv = |c: &[u8]| NewVersion {
            content: b(c),
            preds: vec![1],
            ..NewVersion::default()
        };
        let n = s.add(h, nv(b"two!")).unwrap();
        assert_eq!(n, 2);
        let n3 = s.add(h, nv(b"branch")).unwrap();
        let hist = s.history(h).unwrap();
        assert_eq!(hist.successors(1), vec![2, 3]);
        assert!(hist.is_ancestor(1, n3));
        assert!(!hist.is_ancestor(2, n3));
        assert_eq!(
            bytes_of(s.read(Key::Version(h, 2)).unwrap()).unwrap(),
            b"two!"
        );
        // Labels.
        s.label(h, 2, LabelOp::Add, "stable").unwrap();
        assert_eq!(
            s.label(h, 3, LabelOp::Add, "stable"),
            Err(LabelError::Precondition("must-be-new-label"))
        );
        s.label(h, 3, LabelOp::Set, "stable").unwrap();
        assert_eq!(s.history(h).unwrap().by_label("stable"), Some(3));
        assert_eq!(
            s.label(h, 2, LabelOp::Remove, "stable"),
            Err(LabelError::Precondition("label-must-exist"))
        );
        s.label(h, 3, LabelOp::Remove, "stable").unwrap();
        // Working resources.
        let w = s.new_working(h, 2, b(b"w"), None).unwrap();
        assert_eq!(s.working(w).unwrap().base, 2);
        assert!(!s.remove_history(h));
        s.remove_working(w);
        assert!(s.read(Key::Working(w)).is_err());
        // VCRs move; remove_tree drops the last reference and the history's contents.
        s.move_tree(&p("/f"), &p("/g"));
        assert!(s.vcr(&p("/f")).is_none() && s.vcr(&p("/g")).is_some());
        s.remove_tree(&p("/"));
        assert!(s.history(h).is_none());
        assert!(s.read(Key::Version(h, 1)).is_err());
    }

    #[test]
    fn in_memory() {
        exercise(&VersionStore::default());
    }

    /// X-1ebcf60a52: a version comment past the bound is refused, one at the bound is
    /// kept, and comments count against the retained budget.
    #[test]
    fn version_comments_are_bounded() {
        let s = VersionStore::default();
        let h = s.start(&p("/f"), b(b"one"), None, None).unwrap();
        let nv = |comment: Option<String>| NewVersion {
            content: b(b"two"),
            preds: vec![1],
            comment,
            ..NewVersion::default()
        };
        let e = s
            .add(h, nv(Some("x".repeat(MAX_COMMENT_LEN + 1))))
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::StorageFull);
        let n = s.add(h, nv(Some("x".repeat(MAX_COMMENT_LEN)))).unwrap();
        assert_eq!(n, 2);
        assert_eq!(
            s.history(h)
                .unwrap()
                .versions
                .last()
                .unwrap()
                .comment
                .as_deref(),
            Some("x".repeat(MAX_COMMENT_LEN).as_str())
        );
    }

    #[test]
    fn on_disk() {
        let d = std::env::temp_dir().join(format!("akio-webdav-ver-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        exercise(&VersionStore::on_disk(d.clone()).unwrap());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn baselines_and_workspaces() {
        let s = VersionStore::default();
        let h1 = s.start(&p("/proj/a"), b(b"a"), None, None).unwrap();
        let h2 = s.start(&p("/proj/d/b"), b(b"b"), None, None).unwrap();
        s.start(&p("/other"), b(b"o"), None, None).unwrap();
        let id = s.new_vcc(&p("/proj")).unwrap();
        let vcc = s.vcc(id).unwrap();
        let mut e = vcc.get(1).unwrap().entries.clone();
        e.sort();
        assert_eq!(e, vec![(p("/a"), h1, 1), (p("/d/b"), h2, 1)]);
        s.update_vcr(&p("/proj/a"), |v| v.checked_in = 5);
        assert_eq!(s.add_baseline(id).unwrap(), 2);
        assert!(
            s.vcc(id)
                .unwrap()
                .get(2)
                .unwrap()
                .entries
                .contains(&(p("/a"), h1, 5))
        );
        s.with(|m| m.workspaces.insert(p("/ws")));
        assert_eq!(s.workspace_of(&p("/ws/x/y")), Some(p("/ws")));
        assert_eq!(s.workspace_of(&p("/x")), None);
        // A configuration baseline keeps its histories alive after the VCR is gone.
        s.remove_tree(&p("/proj/a"));
        assert!(s.vcr(&p("/proj/a")).is_none());
        assert!(!s.remove_history(h1));
        assert!(s.history(h1).is_some());
    }

    #[test]
    fn version_storage_is_bounded_and_dropped_with_its_last_reference() {
        let s = VersionStore::default();
        let h = s.start(&p("/v"), b(b"one"), None, None).unwrap();
        for _ in 1..MAX_VERSIONS_PER_HISTORY {
            s.add(
                h,
                NewVersion {
                    content: b(b"x"),
                    ..NewVersion::default()
                },
            )
            .unwrap();
        }
        assert_eq!(
            s.add(
                h,
                NewVersion {
                    content: b(b"x"),
                    ..NewVersion::default()
                }
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::StorageFull
        );

        // The retained-byte cap counts working contents as well as versions.
        let tmp = std::env::temp_dir().join(format!("akio-webdav-full-{}", std::process::id()));
        let file = std::fs::File::create(&tmp).unwrap();
        file.set_len(MAX_RETAINED_BYTES + 1).unwrap();
        let large = Content::File {
            file,
            len: MAX_RETAINED_BYTES + 1,
        };
        assert!(matches!(
            s.new_working(h, 1, Some(large), None),
            Err(WorkingError::Io(e)) if e.kind() == io::ErrorKind::StorageFull
        ));
        let _ = std::fs::remove_file(&tmp);

        // A collection version's member list keeps a history alive.
        let parent = s
            .start(&p("/c"), None, Some(vec![("child".into(), h)]), None)
            .unwrap();
        s.remove_tree(&p("/v"));
        assert!(s.history(h).is_some());
        assert!(!s.remove_history(h));
        s.remove_tree(&p("/c"));
        assert!(s.history(parent).is_none());
        assert!(s.history(h).is_none());
        assert!(matches!(
            s.new_working(h, 1, None, None),
            Err(WorkingError::NotFound)
        ));
        assert_eq!(s.bind_materialized_vcr(&p("/x"), h, 1), None);
    }

    #[test]
    fn concurrent_adds_get_unique_versions() {
        use std::sync::{Arc, Barrier};
        let s = Arc::new(VersionStore::default());
        let h = s.start(&p("/t"), b(b"one"), None, None).unwrap();
        let threads = 8;
        let barrier = Arc::new(Barrier::new(threads));
        let mut all = Vec::new();
        for i in 0..threads {
            let (s, b) = (s.clone(), barrier.clone());
            all.push(std::thread::spawn(move || {
                let content = Some(Content::Bytes(Arc::new(vec![i as u8])));
                b.wait();
                s.add(
                    h,
                    NewVersion {
                        content,
                        ..NewVersion::default()
                    },
                )
                .unwrap()
            }));
        }
        let mut numbers: Vec<u32> = all.into_iter().map(|t| t.join().unwrap()).collect();
        numbers.sort_unstable();
        assert_eq!(numbers, (2..=threads as u32 + 1).collect::<Vec<_>>());
        let hist = s.history(h).unwrap();
        assert_eq!(hist.versions.len(), threads + 1);
        let mut ns: Vec<u32> = hist.versions.iter().map(|v| v.n).collect();
        ns.sort_unstable();
        assert_eq!(ns, (1..=threads as u32 + 1).collect::<Vec<_>>());
    }

    #[test]
    fn histories_labels_baselines_and_activities_are_bounded() {
        let s = VersionStore::default();
        let h = s.start(&p("/f"), b(b""), None, None).unwrap();

        // Label length and per-version count caps.
        let long_label = "a".repeat(MAX_LABEL_LEN + 1);
        assert_eq!(
            s.label(h, 1, LabelOp::Add, &long_label),
            Err(LabelError::StorageFull)
        );
        for i in 0..MAX_LABELS_PER_VERSION {
            s.label(h, 1, LabelOp::Add, &format!("l{i}")).unwrap();
        }
        assert_eq!(
            s.label(h, 1, LabelOp::Add, "overflow"),
            Err(LabelError::StorageFull)
        );

        // Baseline count cap per VCC.
        let vcc_id = s.new_vcc(&p("/")).unwrap();
        for _ in 1..MAX_BASELINES_PER_VCC {
            s.add_baseline(vcc_id).unwrap();
        }
        assert_eq!(
            s.add_baseline(vcc_id).unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );

        // Activity name length and count caps.
        assert_eq!(
            s.add_activity("x".repeat(MAX_ACTIVITY_NAME_LEN + 1), None),
            ActivityCreate::StorageFull
        );
        for i in 0..MAX_ACTIVITIES {
            assert_eq!(
                s.add_activity(format!("a{i}"), None),
                ActivityCreate::Created
            );
        }
        assert_eq!(
            s.add_activity("overflow".into(), None),
            ActivityCreate::StorageFull
        );
        assert_eq!(s.add_activity("a0".into(), None), ActivityCreate::Exists);

        // Zero-byte history count cap.
        let s2 = VersionStore::default();
        for i in 0..MAX_HISTORIES {
            s2.start(&p(&format!("/z{i}")), b(b""), None, None).unwrap();
        }
        assert_eq!(
            s2.start(&p("/overflow"), b(b""), None, None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::StorageFull
        );
    }

    #[test]
    fn bind_unique_in_workspace_and_activity_ref_checks() {
        let s = VersionStore::default();
        let h = s.start(&p("/src"), b(b"v1"), None, None).unwrap();
        s.with(|m| {
            m.workspaces.insert(p("/ws1"));
            m.workspaces.insert(p("/ws2"));
        });
        assert_eq!(s.bind_materialized_vcr_unique(&p("/ws1/a"), h, 1), Ok(true));
        // Second path in same workspace is rejected atomically.
        assert_eq!(
            s.bind_materialized_vcr_unique(&p("/ws1/b"), h, 1),
            Err(BindError::WorkspaceClash)
        );
        // Another workspace can bind the same history.
        assert_eq!(s.bind_materialized_vcr_unique(&p("/ws2/a"), h, 1), Ok(true));

        // Activity cannot be deleted while referenced, and binding a missing activity fails.
        assert_eq!(s.add_activity("act".into(), None), ActivityCreate::Created);
        assert_eq!(
            s.checkout_vcr(&p("/src"), Some("missing".into())),
            Err(CheckoutError::MustBeActivity)
        );
        assert_eq!(s.checkout_vcr(&p("/src"), Some("act".into())), Ok(()));
        assert_eq!(s.remove_activity("act"), RemoveActivity::InUse);
        assert!(matches!(
            s.new_working(h, 1, None, Some("missing".into())),
            Err(WorkingError::MustBeActivity)
        ));
    }
}
