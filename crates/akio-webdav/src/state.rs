//! The server's own state on disk: dead properties, locks, ACLs, owners and version histories,
//! in one text file under the state directory (version contents go beside it, in
//! `versions/`). The file is written whole, to a temporary name then renamed over the old
//! one, after each request that changed the state, so a crash leaves the old or the new file.
//!
//! One record per line, fields separated by spaces and percent-encoded:
//!
//! ```text
//! akio-webdav-state 1
//! prop <path> <xml>
//! lock <token> <path> <deep> <exclusive> <timeout-secs|-> <until-unix-ns|-> <owner-xml|-> <principal|->
//! acl <path> <principal> <grant> <protected> <privilege,...>
//! owner <path> <user>
//! hist <id> <collection>
//! ver <hist> <n> <created-unix-ns> <len> <creator|-> <comment|-> <preds|-> <labels|->
//!     <activity|-> <members|->
//! vcr <path> <hist> <checked-in> <checked-out|-> <merge-set|-> <activity|->
//! work <id> <hist> <base> <activity|-> <created-unix-ns>
//! wspace <path>
//! act <name> <created-unix-ns> <creator|->
//! vcc <id> <root> <checked-out>
//! base <vcc> <n> <created-unix-ns> <entries|->
//! next <id>
//! ```
//!
//! Lists are comma-separated; their items are percent-encoded with `,` and `=` too
//! (`name=history` for members, `path=history:version` for baseline entries).
//!
//! ```text
//! ```

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::acl::{Ace, AclStore, Principal, Privilege};
use crate::lock::{Lock, MemLocks};
use crate::path::DavPath;
use crate::props::PropStore;
use crate::version::{
    Activity, Baseline, History, Model, Vcc, Vcr, Version, VersionStore, Working,
};
use crate::xml::{self, Element};

const MAGIC: &str = "akio-webdav-state 1";

fn enc(s: &str) -> String {
    if s.is_empty() {
        return "%".to_owned();
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '%' => out.push_str("%25"),
            ' ' => out.push_str("%20"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            '\t' => out.push_str("%09"),
            _ => out.push(c),
        }
    }
    out
}

fn dec(s: &str) -> Option<String> {
    if s == "%" {
        return Some(String::new());
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// A list item: percent-encoded, with `,` and `=` too.
fn item(s: &str) -> String {
    enc(s).replace(',', "%2C").replace('=', "%3D")
}

fn list<T>(xs: &[T], f: impl Fn(&T) -> String) -> String {
    if xs.is_empty() {
        "-".to_owned()
    } else {
        xs.iter().map(f).collect::<Vec<_>>().join(",")
    }
}

fn unlist<T>(s: &str, f: impl Fn(&str) -> Option<T>) -> Option<Vec<T>> {
    if s == "-" {
        return Some(Vec::new());
    }
    s.split(',').map(f).collect()
}

fn opt(s: Option<&str>) -> String {
    s.map_or_else(|| "-".to_owned(), enc)
}

fn unopt(s: &str) -> Option<Option<String>> {
    if s == "-" {
        Some(None)
    } else {
        dec(s).map(Some)
    }
}

fn ns(t: SystemTime) -> u128 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos())
}

fn from_ns(s: &str) -> Option<SystemTime> {
    let v: u64 = s.parse().ok()?;
    Some(UNIX_EPOCH + Duration::from_nanos(v))
}

fn principal_str(p: &Principal) -> String {
    match p {
        Principal::All => "all".to_owned(),
        Principal::Authenticated => "authenticated".to_owned(),
        Principal::Unauthenticated => "unauthenticated".to_owned(),
        Principal::Owner => "owner".to_owned(),
        Principal::User(u) => format!("user:{}", enc(u)),
        Principal::Group(g) => format!("group:{}", enc(g)),
    }
}

fn principal_from(s: &str) -> Option<Principal> {
    Some(match s {
        "all" => Principal::All,
        "authenticated" => Principal::Authenticated,
        "unauthenticated" => Principal::Unauthenticated,
        "owner" => Principal::Owner,
        _ => match s.strip_prefix("group:") {
            Some(g) => Principal::Group(dec(g)?),
            None => Principal::User(dec(s.strip_prefix("user:")?)?),
        },
    })
}

fn path_of(s: &str) -> Option<DavPath> {
    let raw = dec(s)?;
    // Saved paths are decoded already: build them segment by segment.
    let mut p = DavPath::root();
    for seg in raw.split('/').filter(|x| !x.is_empty()) {
        p = p.join(seg)?;
    }
    Some(p)
}

/// The state file and the lock that keeps two saves from interleaving.
#[derive(Debug)]
pub(crate) struct StateFile {
    file: PathBuf,
    saving: Mutex<()>,
}

/// What the server keeps beside the file system.
pub(crate) struct Parts<'a> {
    pub(crate) props: &'a PropStore,
    /// The locks, when they are kept in memory (a lock system of the caller's keeps its own).
    pub(crate) locks: Option<&'a MemLocks>,
    pub(crate) acls: &'a AclStore,
    pub(crate) versions: &'a VersionStore,
}

impl StateFile {
    pub(crate) fn new(dir: &Path) -> io::Result<StateFile> {
        std::fs::create_dir_all(dir)?;
        Ok(StateFile {
            file: dir.join("state"),
            saving: Mutex::new(()),
        })
    }

    /// Writes the whole state.
    pub(crate) fn save(&self, parts: &Parts<'_>) -> io::Result<()> {
        let _g = self
            .saving
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut s = String::from(MAGIC);
        s.push('\n');
        for (path, els) in parts.props.snapshot() {
            for el in els {
                s.push_str(&format!(
                    "prop {} {}\n",
                    enc(path.as_str()),
                    enc(&el.to_xml())
                ));
            }
        }
        for (l, until) in parts.locks.map(MemLocks::snapshot).unwrap_or_default() {
            s.push_str(&format!(
                "lock {} {} {} {} {} {} {} {}\n",
                enc(&l.token),
                enc(l.root.as_str()),
                u8::from(l.deep),
                u8::from(l.exclusive),
                l.timeout
                    .map_or_else(|| "-".to_owned(), |d| d.as_secs().to_string()),
                until.map_or_else(|| "-".to_owned(), |u| ns(u).to_string()),
                opt(l.owner.as_deref()),
                opt(l.principal.as_deref()),
            ));
        }
        let (acls, owners) = parts.acls.snapshot();
        for (path, aces) in acls {
            for a in aces {
                let privs: Vec<&str> = a.privileges.iter().map(|p| p.name()).collect();
                s.push_str(&format!(
                    "acl {} {} {} {} {}\n",
                    enc(path.as_str()),
                    principal_str(&a.principal),
                    u8::from(a.grant),
                    u8::from(a.protected),
                    enc(&privs.join(",")),
                ));
            }
        }
        for (path, user) in owners {
            s.push_str(&format!("owner {} {}\n", enc(path.as_str()), enc(&user)));
        }
        let m = parts.versions.model();
        for h in m.histories.values() {
            s.push_str(&format!("hist {} {}\n", h.id, u8::from(h.collection)));
            for v in &h.versions {
                s.push_str(&format!(
                    "ver {} {} {} {} {} {} {} {} {} {}\n",
                    h.id,
                    v.n,
                    ns(v.created),
                    v.len,
                    opt(v.creator.as_deref()),
                    opt(v.comment.as_deref()),
                    list(&v.preds, u32::to_string),
                    list(&v.labels, |l| item(l)),
                    opt(v.activity.as_deref()),
                    match &v.members {
                        None => "-".to_owned(),
                        Some(ms) if ms.is_empty() => "=".to_owned(),
                        Some(ms) => list(ms, |(n, mh)| format!("{}={mh}", item(n))),
                    },
                ));
            }
        }
        for (p, v) in &m.vcrs {
            s.push_str(&format!(
                "vcr {} {} {} {} {} {}\n",
                enc(p.as_str()),
                v.history,
                v.checked_in,
                v.checked_out
                    .map_or_else(|| "-".to_owned(), |n| n.to_string()),
                list(&v.merge_set, u32::to_string),
                opt(v.activity.as_deref()),
            ));
        }
        for w in m.working.values() {
            s.push_str(&format!(
                "work {} {} {} {} {}\n",
                w.id,
                w.history,
                w.base,
                opt(w.activity.as_deref()),
                ns(w.created)
            ));
        }
        for p in &m.workspaces {
            s.push_str(&format!("wspace {}\n", enc(p.as_str())));
        }
        for (name, a) in &m.activities {
            s.push_str(&format!(
                "act {} {} {}\n",
                enc(name),
                ns(a.created),
                opt(a.creator.as_deref())
            ));
        }
        for c in m.vccs.values() {
            s.push_str(&format!(
                "vcc {} {} {}\n",
                c.id,
                enc(c.root.as_str()),
                u8::from(c.checked_out)
            ));
            for b in &c.baselines {
                s.push_str(&format!(
                    "base {} {} {} {}\n",
                    c.id,
                    b.n,
                    ns(b.created),
                    list(&b.entries, |(p, h, x)| format!(
                        "{}={h}:{x}",
                        item(p.as_str())
                    )),
                ));
            }
        }
        s.push_str(&format!("next {}\n", m.next_id));
        let tmp = self.file.with_extension("tmp");
        std::fs::write(&tmp, s)?;
        std::fs::rename(tmp, &self.file)
    }

    /// Reads the state back, keeping only what `exists` says is still there. A missing file
    /// is an empty state; a damaged one is an error.
    pub(crate) fn load(
        &self,
        parts: &Parts<'_>,
        exists: impl Fn(&DavPath) -> bool,
    ) -> io::Result<()> {
        let text = match std::fs::read_to_string(&self.file) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let bad = |line: usize| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("webdav state file: bad line {line}"),
            )
        };
        let mut lines = text.lines().enumerate();
        if lines.next().map(|(_, l)| l) != Some(MAGIC) {
            return Err(bad(1));
        }
        let mut props: BTreeMap<DavPath, Vec<Element>> = BTreeMap::new();
        let mut locks = Vec::new();
        let mut acls: BTreeMap<DavPath, Vec<Ace>> = BTreeMap::new();
        let mut model = Model {
            next_id: 1,
            ..Model::default()
        };
        for (i, line) in lines {
            let f: Vec<&str> = line.split(' ').collect();
            let ok = (|| -> Option<()> {
                match f.first().copied()? {
                    "prop" if f.len() == 3 => {
                        let p = path_of(f[1])?;
                        let el = xml::parse(dec(f[2])?.as_bytes()).ok()?;
                        props.entry(p).or_default().push(el);
                    }
                    // A ninth field, the principal, since akio 1.0's gateway options.
                    "lock" if f.len() == 8 || f.len() == 9 => {
                        let timeout = match f[5] {
                            "-" => None,
                            t => Some(Duration::from_secs(t.parse().ok()?)),
                        };
                        let until = match f[6] {
                            "-" => None,
                            t => Some(from_ns(t)?),
                        };
                        let l = Lock::saved(
                            dec(f[1])?,
                            path_of(f[2])?,
                            f[3] == "1",
                            f[4] == "1",
                            unopt(f[7])?,
                            match f.get(8) {
                                Some(x) => unopt(x)?,
                                None => None,
                            },
                            timeout,
                        );
                        locks.push((l, until));
                    }
                    "acl" if f.len() == 6 => {
                        let privileges = dec(f[5])?
                            .split(',')
                            .filter(|x| !x.is_empty())
                            .map(Privilege::from_name)
                            .collect::<Option<Vec<_>>>()?;
                        let mut ace = if f[3] == "1" {
                            Ace::grant(principal_from(f[2])?, &privileges)
                        } else {
                            Ace::deny(principal_from(f[2])?, &privileges)
                        };
                        ace.protected = f[4] == "1";
                        acls.entry(path_of(f[1])?).or_default().push(ace);
                    }
                    "owner" if f.len() == 3 => {
                        let p = path_of(f[1])?;
                        if exists(&p) {
                            parts.acls.set_owner(&p, &dec(f[2])?);
                        }
                    }
                    "hist" if f.len() == 3 => {
                        let id: u64 = f[1].parse().ok()?;
                        model.histories.insert(
                            id,
                            History {
                                id,
                                collection: f[2] == "1",
                                versions: Vec::new(),
                            },
                        );
                    }
                    "ver" if f.len() == 11 => {
                        let h = model.histories.get_mut(&f[1].parse().ok()?)?;
                        h.versions.push(Version {
                            n: f[2].parse().ok()?,
                            created: from_ns(f[3])?,
                            len: f[4].parse().ok()?,
                            creator: unopt(f[5])?,
                            comment: unopt(f[6])?,
                            preds: unlist(f[7], |x| x.parse().ok())?,
                            labels: unlist(f[8], dec)?,
                            activity: unopt(f[9])?,
                            members: match f[10] {
                                "-" => None,
                                "=" => Some(Vec::new()),
                                x => Some(unlist(x, |it| {
                                    let (n, h) = it.split_once('=')?;
                                    Some((dec(n)?, h.parse().ok()?))
                                })?),
                            },
                        });
                    }
                    "vcr" if f.len() == 7 => {
                        model.vcrs.insert(
                            path_of(f[1])?,
                            Vcr {
                                history: f[2].parse().ok()?,
                                checked_in: f[3].parse().ok()?,
                                checked_out: match f[4] {
                                    "-" => None,
                                    n => Some(n.parse().ok()?),
                                },
                                merge_set: unlist(f[5], |x| x.parse().ok())?,
                                activity: unopt(f[6])?,
                            },
                        );
                    }
                    "work" if f.len() == 6 => {
                        let id: u64 = f[1].parse().ok()?;
                        model.working.insert(
                            id,
                            Working {
                                id,
                                history: f[2].parse().ok()?,
                                base: f[3].parse().ok()?,
                                activity: unopt(f[4])?,
                                created: from_ns(f[5])?,
                            },
                        );
                    }
                    "wspace" if f.len() == 2 => {
                        model.workspaces.insert(path_of(f[1])?);
                    }
                    "act" if f.len() == 4 => {
                        model.activities.insert(
                            dec(f[1])?,
                            Activity {
                                created: from_ns(f[2])?,
                                creator: unopt(f[3])?,
                            },
                        );
                    }
                    "vcc" if f.len() == 4 => {
                        let id: u64 = f[1].parse().ok()?;
                        model.vccs.insert(
                            id,
                            Vcc {
                                id,
                                root: path_of(f[2])?,
                                checked_out: f[3] == "1",
                                baselines: Vec::new(),
                            },
                        );
                    }
                    "base" if f.len() == 5 => {
                        let c = model.vccs.get_mut(&f[1].parse().ok()?)?;
                        c.baselines.push(Baseline {
                            n: f[2].parse().ok()?,
                            created: from_ns(f[3])?,
                            entries: unlist(f[4], |it| {
                                let (p, hx) = it.split_once('=')?;
                                let (h, x) = hx.split_once(':')?;
                                Some((path_of(p)?, h.parse().ok()?, x.parse().ok()?))
                            })?,
                        });
                    }
                    "next" if f.len() == 2 => model.next_id = f[1].parse().ok()?,
                    _ => return None,
                }
                Some(())
            })();
            if ok.is_none() {
                return Err(bad(i + 1));
            }
        }
        parts
            .props
            .restore(props.into_iter().filter(|(p, _)| exists(p)).collect());
        if let Some(m) = parts.locks {
            m.restore(locks.into_iter().filter(|(l, _)| exists(&l.root)).collect());
        }
        for (p, aces) in acls {
            if exists(&p) {
                parts.acls.set(&p, aces);
            }
        }
        model.vcrs.retain(|p, _| exists(p));
        model.workspaces.retain(|p| exists(p));
        model.vccs.retain(|_, c| exists(&c.root));
        parts.versions.restore(model);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock::LockSystem;
    use crate::props::Patch;
    use crate::xml::Name;

    #[test]
    fn escapes() {
        for s in ["", "a b", "100%", "x\ny\r\tz", "中文 <a/>"] {
            assert_eq!(dec(&enc(s)).as_deref(), Some(s));
            assert!(!enc(s).contains([' ', '\n']));
        }
    }

    #[test]
    fn round_trip() {
        let dir = std::env::temp_dir().join(format!("akio-webdav-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let p = |s: &str| DavPath::parse(s, "").unwrap();
        let (props, locks, acls, versions) = (
            PropStore::default(),
            MemLocks::default(),
            AclStore::default(),
            VersionStore::default(),
        );
        let mut el = Element::new(Name::new("urn:x", "a"));
        el.children.push(xml::Node::Text("v w\n%".into()));
        props
            .patch(&p("/sp ace/f"), vec![Patch::Set(el.clone())])
            .unwrap();
        props
            .patch(&p("/gone"), vec![Patch::Set(el.clone())])
            .unwrap();
        let l = locks
            .lock(crate::lock::NewLock {
                root: p("/sp ace/f"),
                deep: false,
                exclusive: true,
                owner: Some("<owner xmlns=\"DAV:\">me</owner>".into()),
                principal: Some("ann b".into()),
                timeout: Some(Duration::from_secs(600)),
            })
            .unwrap();
        acls.set(
            &p("/sp ace"),
            vec![
                Ace::grant(
                    Principal::User("a b".into()),
                    &[Privilege::Read, Privilege::Write],
                ),
                Ace::deny(Principal::All, &[Privilege::All]).protected(),
            ],
        );
        acls.set_owner(&p("/sp ace/f"), "a b");
        let h = versions
            .start(
                &p("/sp ace/f"),
                Some(crate::fs::Content::Bytes(std::sync::Arc::new(
                    b"x".to_vec(),
                ))),
                None,
                Some("a b"),
            )
            .unwrap();
        versions
            .add(
                h,
                crate::version::NewVersion {
                    members: Some(vec![("x,y=z".into(), 7)]),
                    preds: vec![1],
                    activity: Some("fix 1".into()),
                    ..crate::version::NewVersion::default()
                },
            )
            .unwrap();
        versions
            .label(h, 1, crate::version::LabelOp::Add, "v 1,0")
            .unwrap();
        // Register the workspace and activity before referencing them: `new_working`
        // now validates that a requested activity exists (audit finding X-eb5ab2462f).
        versions.with(|m| {
            m.workspaces.insert(p("/sp ace"));
            m.activities.insert(
                "fix 1".into(),
                Activity {
                    created: SystemTime::now(),
                    creator: None,
                },
            );
        });
        versions
            .new_working(h, 1, None, Some("fix 1".into()))
            .unwrap();
        versions.new_vcc(&p("/sp ace")).unwrap();
        let parts = Parts {
            props: &props,
            locks: Some(&locks),
            acls: &acls,
            versions: &versions,
        };
        let sf = StateFile::new(&dir).unwrap();
        sf.save(&parts).unwrap();

        let (props2, locks2, acls2, versions2) = (
            PropStore::default(),
            MemLocks::default(),
            AclStore::default(),
            VersionStore::default(),
        );
        let parts2 = Parts {
            props: &props2,
            locks: Some(&locks2),
            acls: &acls2,
            versions: &versions2,
        };
        sf.load(&parts2, |x| x.as_str() != "/gone").unwrap();
        assert_eq!(props2.get(&p("/sp ace/f")), vec![el]);
        assert!(props2.get(&p("/gone")).is_empty());
        let l2 = locks2.get(&l.token).unwrap().unwrap();
        assert_eq!(l2.principal.as_deref(), Some("ann b"));
        assert_eq!(
            (l2.root.clone(), l2.exclusive, l2.owner.clone()),
            (l.root, true, l.owner)
        );
        assert!(l2.remaining(std::time::Instant::now()).unwrap() > Duration::from_secs(590));
        assert_eq!(acls2.own(&p("/sp ace")), acls.own(&p("/sp ace")));
        assert_eq!(acls2.owner(&p("/sp ace/f")).as_deref(), Some("a b"));
        let (m1, m2) = (versions.model(), versions2.model());
        assert_eq!(m1.histories, m2.histories);
        assert_eq!(m1.vcrs, m2.vcrs);
        assert_eq!(m1.working, m2.working);
        assert_eq!(m1.workspaces, m2.workspaces);
        assert_eq!(m1.vccs.len(), m2.vccs.len());
        assert_eq!(m1.next_id, m2.next_id);
        std::fs::write(dir.join("state"), "akio-webdav-state 1\nbogus line\n").unwrap();
        assert!(sf.load(&parts2, |_| true).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
