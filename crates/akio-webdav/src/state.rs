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
//! lock <token> <path> <deep> <exclusive> <timeout-secs|-> <until-unix-ms|-> <owner-xml|->
//! acl <path> <principal> <grant> <protected> <privilege,...>
//! owner <path> <user>
//! hist <path> <id> <checked-out|->
//! ver <path> <n> <created-unix-ms> <len> <creator|-> <comment|->
//! next <id>
//! ```

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::acl::{Ace, AclStore, Principal, Privilege};
use crate::lock::{Lock, LockManager};
use crate::path::DavPath;
use crate::props::PropStore;
use crate::version::{History, Version, VersionStore};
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

fn ms(t: SystemTime) -> u128 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis())
}

fn from_ms(s: &str) -> Option<SystemTime> {
    let v: u64 = s.parse().ok()?;
    Some(UNIX_EPOCH + Duration::from_millis(v))
}

fn principal_str(p: &Principal) -> String {
    match p {
        Principal::All => "all".to_owned(),
        Principal::Authenticated => "authenticated".to_owned(),
        Principal::Unauthenticated => "unauthenticated".to_owned(),
        Principal::Owner => "owner".to_owned(),
        Principal::User(u) => format!("user:{}", enc(u)),
    }
}

fn principal_from(s: &str) -> Option<Principal> {
    Some(match s {
        "all" => Principal::All,
        "authenticated" => Principal::Authenticated,
        "unauthenticated" => Principal::Unauthenticated,
        "owner" => Principal::Owner,
        _ => Principal::User(dec(s.strip_prefix("user:")?)?),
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
    pub(crate) locks: &'a LockManager,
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
        for (l, until) in parts.locks.snapshot() {
            s.push_str(&format!(
                "lock {} {} {} {} {} {} {}\n",
                enc(&l.token),
                enc(l.root.as_str()),
                u8::from(l.deep),
                u8::from(l.exclusive),
                l.timeout
                    .map_or_else(|| "-".to_owned(), |d| d.as_secs().to_string()),
                until.map_or_else(|| "-".to_owned(), |u| ms(u).to_string()),
                opt(l.owner.as_deref()),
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
        let (hists, next) = parts.versions.snapshot();
        for (path, h) in hists {
            s.push_str(&format!(
                "hist {} {} {}\n",
                enc(path.as_str()),
                h.id,
                h.checked_out
                    .map_or_else(|| "-".to_owned(), |n| n.to_string())
            ));
            for v in h.versions {
                s.push_str(&format!(
                    "ver {} {} {} {} {} {}\n",
                    enc(path.as_str()),
                    v.n,
                    ms(v.created),
                    v.len,
                    opt(v.creator.as_deref()),
                    opt(v.comment.as_deref()),
                ));
            }
        }
        s.push_str(&format!("next {next}\n"));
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
        let mut hists: BTreeMap<DavPath, History> = BTreeMap::new();
        let mut next = 1;
        for (i, line) in lines {
            let f: Vec<&str> = line.split(' ').collect();
            let ok = (|| -> Option<()> {
                match f.first().copied()? {
                    "prop" if f.len() == 3 => {
                        let p = path_of(f[1])?;
                        let el = xml::parse(dec(f[2])?.as_bytes()).ok()?;
                        props.entry(p).or_default().push(el);
                    }
                    "lock" if f.len() == 8 => {
                        let timeout = match f[5] {
                            "-" => None,
                            t => Some(Duration::from_secs(t.parse().ok()?)),
                        };
                        let until = match f[6] {
                            "-" => None,
                            t => Some(from_ms(t)?),
                        };
                        let l = Lock::saved(
                            dec(f[1])?,
                            path_of(f[2])?,
                            f[3] == "1",
                            f[4] == "1",
                            unopt(f[7])?,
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
                    "hist" if f.len() == 4 => {
                        let checked_out = match f[3] {
                            "-" => None,
                            n => Some(n.parse().ok()?),
                        };
                        hists.insert(
                            path_of(f[1])?,
                            History {
                                id: f[2].parse().ok()?,
                                versions: Vec::new(),
                                checked_out,
                            },
                        );
                    }
                    "ver" if f.len() == 7 => {
                        let h = hists.get_mut(&path_of(f[1])?)?;
                        h.versions.push(Version {
                            n: f[2].parse().ok()?,
                            created: from_ms(f[3])?,
                            len: f[4].parse().ok()?,
                            creator: unopt(f[5])?,
                            comment: unopt(f[6])?,
                        });
                    }
                    "next" if f.len() == 2 => next = f[1].parse().ok()?,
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
        parts
            .locks
            .restore(locks.into_iter().filter(|(l, _)| exists(&l.root)).collect());
        for (p, aces) in acls {
            if exists(&p) {
                parts.acls.set(&p, aces);
            }
        }
        parts
            .versions
            .restore(hists.into_iter().filter(|(p, _)| exists(p)).collect(), next);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
            LockManager::default(),
            AclStore::default(),
            VersionStore::default(),
        );
        let mut el = Element::new(Name::new("urn:x", "a"));
        el.children.push(xml::Node::Text("v w\n%".into()));
        props.patch(&p("/sp ace/f"), vec![Patch::Set(el.clone())]);
        props.patch(&p("/gone"), vec![Patch::Set(el.clone())]);
        let l = locks
            .lock(crate::lock::NewLock {
                root: p("/sp ace/f"),
                deep: false,
                exclusive: true,
                owner: Some("<owner xmlns=\"DAV:\">me</owner>".into()),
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
        versions
            .start(
                &p("/sp ace/f"),
                crate::fs::Content::Bytes(std::sync::Arc::new(b"x".to_vec())),
                Some("a b"),
            )
            .unwrap();
        let parts = Parts {
            props: &props,
            locks: &locks,
            acls: &acls,
            versions: &versions,
        };
        let sf = StateFile::new(&dir).unwrap();
        sf.save(&parts).unwrap();

        let (props2, locks2, acls2, versions2) = (
            PropStore::default(),
            LockManager::default(),
            AclStore::default(),
            VersionStore::default(),
        );
        let parts2 = Parts {
            props: &props2,
            locks: &locks2,
            acls: &acls2,
            versions: &versions2,
        };
        sf.load(&parts2, |x| x.as_str() != "/gone").unwrap();
        assert_eq!(props2.get(&p("/sp ace/f")), vec![el]);
        assert!(props2.get(&p("/gone")).is_empty());
        let l2 = locks2.get(&l.token).unwrap();
        assert_eq!(
            (l2.root.clone(), l2.exclusive, l2.owner.clone()),
            (l.root, true, l.owner)
        );
        assert!(l2.remaining(std::time::Instant::now()).unwrap() > Duration::from_secs(590));
        assert_eq!(acls2.own(&p("/sp ace")), acls.own(&p("/sp ace")));
        assert_eq!(acls2.owner(&p("/sp ace/f")).as_deref(), Some("a b"));
        assert_eq!(versions2.get(&p("/sp ace/f")).unwrap().versions.len(), 1);
        std::fs::write(dir.join("state"), "akio-webdav-state 1\nbogus line\n").unwrap();
        assert!(sf.load(&parts2, |_| true).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
