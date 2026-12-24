//! Every kind of resource the server answers for: files and collections of the file system,
//! the versioning resources it keeps itself (under `<prefix>/.webdav/`), and principals.
//!
//! The versioning namespace:
//!
//! ```text
//! /.webdav/                         the root of it (a collection)
//! /.webdav/history/                 the version histories (DAV:version-history-collection-set)
//! /.webdav/history/<h>              a version history
//! /.webdav/history/<h>/<n>          a version
//! /.webdav/working/<w>              a working resource
//! /.webdav/activity/                the activities (DAV:activity-collection-set)
//! /.webdav/activity/<name>          an activity
//! /.webdav/vcc/<id>                 a version-controlled configuration
//! /.webdav/baseline/<id>/<n>        a baseline
//! /.webdav/baseline/<id>/<n>/tree/  its baseline collection (read-only, its versions)
//! ```

use std::fmt::Write as _;
use std::time::Instant;

use akio_http::Request;
use akio_http::message::format_http_date;

use crate::acl::{self, Privilege};
use crate::dav::{Call, Find, Inner, Live, rfc3339, status_line, unix_secs};
use crate::fs::Metadata;
use crate::path::{DavPath, uri_path};
use crate::version::Key;
use crate::xml::{self, DAV, Element, Name, escape};

/// The first segment of the versioning namespace.
pub(crate) const META: &str = ".webdav";

/// A resource.
#[derive(Clone, Debug)]
pub(crate) enum Res {
    Fs(DavPath, Metadata),
    MetaRoot,
    Histories,
    History(u64),
    Version(u64, u32),
    Working(u64),
    Activities,
    Activity(String),
    Vcc(u64),
    Baseline(u64, u32),
    /// A baseline's collection at a path below its root (`/` for the root).
    Tree(u64, u32, DavPath),
    Principals,
    Principal(String),
}

/// What a path in the versioning namespace names, unchecked.
pub(crate) enum MetaPath {
    Root,
    Histories,
    History(u64),
    Version(u64, u32),
    Working(u64),
    Activities,
    Activity(String),
    Vcc(u64),
    Baseline(u64, u32),
    Tree(u64, u32, DavPath),
}

/// Whether `path` is in the versioning namespace.
pub(crate) fn is_meta(path: &DavPath) -> bool {
    path.segments().next() == Some(META)
}

pub(crate) fn parse_meta(path: &DavPath) -> Option<MetaPath> {
    let segs: Vec<&str> = path.segments().collect();
    if segs.first() != Some(&META) {
        return None;
    }
    let num = |s: &str| s.parse::<u64>().ok();
    Some(match &segs[1..] {
        [] => MetaPath::Root,
        ["history"] => MetaPath::Histories,
        ["history", h] => MetaPath::History(num(h)?),
        ["history", h, n] => MetaPath::Version(num(h)?, n.parse().ok()?),
        ["working", w] => MetaPath::Working(num(w)?),
        ["activity"] => MetaPath::Activities,
        ["activity", a] => MetaPath::Activity((*a).to_owned()),
        ["vcc", v] => MetaPath::Vcc(num(v)?),
        ["baseline", v, n] => MetaPath::Baseline(num(v)?, n.parse().ok()?),
        ["baseline", v, n, "tree", rest @ ..] => {
            let mut p = DavPath::root();
            for seg in rest {
                p = p.join(seg)?;
            }
            MetaPath::Tree(num(v)?, n.parse().ok()?, p)
        }
        _ => return None,
    })
}

fn meta_path(segs: &[&str]) -> DavPath {
    let mut p = DavPath::root().join(META).unwrap_or_else(DavPath::root);
    for s in segs {
        if let Some(q) = p.join(s) {
            p = q;
        }
    }
    p
}

/// The props `allprop` returns for each kind, beside dead properties.
fn names_of(r: &Res) -> &'static [&'static str] {
    match r {
        Res::Fs(..) => &[],
        Res::MetaRoot | Res::Histories | Res::Activities | Res::Principals => {
            &["resourcetype", "displayname"]
        }
        Res::History(_) => &[
            "resourcetype",
            "displayname",
            "version-set",
            "root-version",
            "creationdate",
        ],
        Res::Version(..) | Res::Baseline(..) => &[
            "resourcetype",
            "version-name",
            "creator-displayname",
            "comment",
            "getcontentlength",
            "getlastmodified",
            "creationdate",
            "getcontenttype",
            "getetag",
            "predecessor-set",
            "successor-set",
            "checkout-set",
            "label-name-set",
            "version-history",
            "activity-set",
            "version-controlled-binding-set",
            "baseline-collection",
        ],
        Res::Working(_) => &[
            "resourcetype",
            "checked-out",
            "predecessor-set",
            "version-history",
            "activity-set",
            "getcontentlength",
            "getlastmodified",
            "getcontenttype",
            "getetag",
        ],
        Res::Activity(_) => &[
            "resourcetype",
            "displayname",
            "activity-version-set",
            "activity-checkout-set",
            "subactivity-set",
            "current-workspace-set",
            "creationdate",
            "creator-displayname",
        ],
        Res::Vcc(_) => &[
            "resourcetype",
            "checked-in",
            "checked-out",
            "baseline-controlled-collection",
        ],
        Res::Tree(..) => &[
            "resourcetype",
            "checked-in",
            "getcontentlength",
            "getlastmodified",
            "getcontenttype",
        ],
        Res::Principal(_) => &[
            "resourcetype",
            "displayname",
            "principal-URL",
            "alternate-URI-set",
            "group-member-set",
            "group-membership",
        ],
    }
}

/// The methods each kind answers (`DAV:supported-method-set`).
fn methods_of(r: &Res) -> &'static [&'static str] {
    match r {
        Res::Fs(_, m) if m.is_dir => &[
            "OPTIONS",
            "GET",
            "HEAD",
            "DELETE",
            "COPY",
            "MOVE",
            "PROPFIND",
            "PROPPATCH",
            "LOCK",
            "UNLOCK",
            "ACL",
            "SEARCH",
            "REPORT",
            "MKCOL",
            "VERSION-CONTROL",
            "CHECKOUT",
            "CHECKIN",
            "UNCHECKOUT",
            "UPDATE",
            "MERGE",
            "LABEL",
            "MKWORKSPACE",
            "BASELINE-CONTROL",
        ],
        Res::Fs(..) => &[
            "OPTIONS",
            "GET",
            "HEAD",
            "PUT",
            "DELETE",
            "COPY",
            "MOVE",
            "PROPFIND",
            "PROPPATCH",
            "LOCK",
            "UNLOCK",
            "ACL",
            "REPORT",
            "VERSION-CONTROL",
            "CHECKOUT",
            "CHECKIN",
            "UNCHECKOUT",
            "UPDATE",
            "MERGE",
            "LABEL",
        ],
        Res::Version(..) => &[
            "OPTIONS", "GET", "HEAD", "PROPFIND", "REPORT", "LABEL", "CHECKOUT",
        ],
        Res::History(_) => &["OPTIONS", "PROPFIND", "REPORT", "DELETE"],
        Res::Working(_) => &[
            "OPTIONS",
            "GET",
            "HEAD",
            "PUT",
            "PROPFIND",
            "PROPPATCH",
            "DELETE",
            "CHECKIN",
            "UNCHECKOUT",
            "REPORT",
        ],
        Res::Activity(_) => &["OPTIONS", "PROPFIND", "PROPPATCH", "DELETE", "REPORT"],
        Res::Vcc(_) => &[
            "OPTIONS",
            "PROPFIND",
            "CHECKOUT",
            "CHECKIN",
            "UNCHECKOUT",
            "REPORT",
        ],
        Res::Baseline(..) => &["OPTIONS", "PROPFIND", "REPORT"],
        Res::Tree(..) => &["OPTIONS", "GET", "HEAD", "PROPFIND", "REPORT"],
        Res::MetaRoot | Res::Histories | Res::Activities => {
            &["OPTIONS", "GET", "HEAD", "PROPFIND", "MKACTIVITY"]
        }
        Res::Principals | Res::Principal(_) => &["OPTIONS", "GET", "HEAD", "PROPFIND", "REPORT"],
    }
}

pub(crate) fn reports_of(r: &Res) -> &'static [&'static str] {
    match r {
        Res::Version(..) | Res::History(_) => &["version-tree", "expand-property"],
        Res::Baseline(..) => &["compare-baseline", "expand-property"],
        Res::Principals | Res::Principal(_) => &[
            "principal-property-search",
            "principal-search-property-set",
            "principal-match",
            "expand-property",
        ],
        Res::Fs(_, m) if m.is_dir => &[
            "expand-property",
            "locate-by-history",
            "principal-match",
            "acl-principal-prop-set",
            "version-tree",
        ],
        Res::Fs(..) => &["expand-property", "acl-principal-prop-set", "version-tree"],
        _ => &["expand-property"],
    }
}

impl Inner {
    // --- Naming ------------------------------------------------------------------------------

    pub(crate) fn res_href(&self, r: &Res) -> String {
        let m = |segs: &[&str], coll: bool| meta_path(segs).href(&self.prefix, coll);
        match r {
            Res::Fs(p, meta) => self.href(p, meta.is_dir),
            Res::MetaRoot => m(&[], true),
            Res::Histories => m(&["history"], true),
            Res::History(h) => m(&["history", &h.to_string()], false),
            Res::Version(h, n) => m(&["history", &h.to_string(), &n.to_string()], false),
            Res::Working(w) => m(&["working", &w.to_string()], false),
            Res::Activities => m(&["activity"], true),
            Res::Activity(a) => m(&["activity", a], false),
            Res::Vcc(v) => m(&["vcc", &v.to_string()], false),
            Res::Baseline(v, n) => m(&["baseline", &v.to_string(), &n.to_string()], false),
            Res::Tree(v, n, rel) => {
                let mut segs = vec![
                    "baseline".to_owned(),
                    v.to_string(),
                    n.to_string(),
                    "tree".to_owned(),
                ];
                segs.extend(rel.segments().map(str::to_owned));
                let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
                let coll = self
                    .tree_entry(*v, *n, rel)
                    .is_none_or(|(h, _)| self.versions.history(h).is_some_and(|x| x.collection));
                m(&refs, coll)
            }
            Res::Principals => self.principals.clone(),
            Res::Principal(n) => acl::user_href(&self.principals, n),
        }
    }

    pub(crate) fn version_url(&self, h: u64, n: u32) -> String {
        self.res_href(&Res::Version(h, n))
    }

    /// The resource a path under the prefix names (a missing one: `None`). `version` is a
    /// `?version=N` on a version-controlled resource.
    pub(crate) fn res_at(&self, path: &DavPath, version: Option<u32>) -> Option<Res> {
        if let Some(n) = version {
            let v = self.versions.vcr(path)?;
            self.versions.history(v.history)?.get(n)?;
            return Some(Res::Version(v.history, n));
        }
        let Some(mp) = parse_meta(path) else {
            return self
                .fs
                .metadata(path)
                .ok()
                .map(|m| Res::Fs(path.clone(), m));
        };
        let vs = &self.versions;
        Some(match mp {
            MetaPath::Root => Res::MetaRoot,
            MetaPath::Histories => Res::Histories,
            MetaPath::History(h) => {
                vs.history(h)?;
                Res::History(h)
            }
            MetaPath::Version(h, n) => {
                vs.history(h)?.get(n)?;
                Res::Version(h, n)
            }
            MetaPath::Working(w) => {
                vs.working(w)?;
                Res::Working(w)
            }
            MetaPath::Activities => Res::Activities,
            MetaPath::Activity(a) => {
                vs.with(|m| m.activities.contains_key(&a)).then_some(())?;
                Res::Activity(a)
            }
            MetaPath::Vcc(v) => {
                vs.vcc(v)?;
                Res::Vcc(v)
            }
            MetaPath::Baseline(v, n) => {
                vs.vcc(v)?.get(n)?;
                Res::Baseline(v, n)
            }
            MetaPath::Tree(v, n, rel) => {
                let b = vs.vcc(v)?.get(n)?.clone();
                let exists = rel.is_root() || b.entries.iter().any(|(p, _, _)| rel.contains(p));
                exists.then_some(())?;
                Res::Tree(v, n, rel)
            }
        })
    }

    /// The resource an href names: one under the prefix, or a principal.
    pub(crate) fn res_of_href(&self, req: &Request, href: &str) -> Option<Res> {
        let (_, raw) = uri_path(href.trim())?;
        if let Some(r) = self.principal_at(raw) {
            return Some(r);
        }
        let (raw, query) = match href.split_once('?') {
            Some((_, q)) => (raw, Some(q)),
            None => (raw, None),
        };
        let version = query
            .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("version=")))
            .and_then(|v| v.parse().ok());
        let path = self.uri_to_path(req, raw).ok()?;
        if self.hidden(&path) || (!self.extensions && is_meta(&path)) {
            return None;
        }
        self.res_at(&path, version)
    }

    /// The baseline entry at `rel`.
    pub(crate) fn tree_entry(&self, v: u64, n: u32, rel: &DavPath) -> Option<(u64, u32)> {
        let vcc = self.versions.vcc(v)?;
        let b = vcc.get(n)?;
        b.entries
            .iter()
            .find(|(p, _, _)| p == rel)
            .map(|(_, h, x)| (*h, *x))
    }

    /// Where a resource's dead properties are kept: its path (meta resources too).
    pub(crate) fn res_dead_key(&self, r: &Res) -> Option<DavPath> {
        match r {
            Res::Fs(p, _) => Some(p.clone()),
            Res::Working(w) => Some(meta_path(&["working", &w.to_string()])),
            Res::Activity(a) => Some(meta_path(&["activity", a])),
            Res::Version(h, n) => Some(meta_path(&["history", &h.to_string(), &n.to_string()])),
            _ => None,
        }
    }

    /// The members of a collection resource.
    pub(crate) fn res_children(&self, call: &Call<'_>, r: &Res) -> Vec<Res> {
        match r {
            Res::MetaRoot => vec![Res::Histories, Res::Activities],
            Res::Histories => self
                .versions
                .with(|m| m.histories.keys().copied().collect::<Vec<_>>())
                .into_iter()
                .filter(|h| self.meta_owner_readable(call, &Res::History(*h)))
                .map(Res::History)
                .collect(),
            Res::Activities => self
                .versions
                .with(|m| m.activities.keys().cloned().collect::<Vec<_>>())
                .into_iter()
                .map(Res::Activity)
                .collect(),
            Res::Tree(v, n, rel) => {
                let Some(b) = self.versions.vcc(*v).and_then(|c| c.get(*n).cloned()) else {
                    return Vec::new();
                };
                let mut names: Vec<String> = b
                    .entries
                    .iter()
                    .filter_map(|(p, _, _)| {
                        if p == rel || !rel.contains(p) {
                            return None;
                        }
                        let below = rel.rebase(p, &DavPath::root())?;
                        below.segments().next().map(str::to_owned)
                    })
                    .collect();
                names.sort();
                names.dedup();
                names
                    .into_iter()
                    .filter_map(|n2| rel.join(&n2).map(|p| Res::Tree(*v, *n, p)))
                    .collect()
            }
            Res::Principals => self
                .principal_names(call)
                .into_iter()
                .map(Res::Principal)
                .collect(),
            _ => Vec::new(),
        }
    }

    // --- Properties --------------------------------------------------------------------------

    fn href_xml(&self, h: &str) -> String {
        format!("<D:href>{}</D:href>", escape(h))
    }

    fn version_value(&self, call: &Call<'_>, h: u64, n: u32, local: &str) -> Live {
        let Some(hist) = self.versions.history(h) else {
            return Live::Absent;
        };
        let Some(v) = hist.get(n) else {
            return Live::Absent;
        };
        let val = Live::Value;
        match local {
            "resourcetype" => val(String::new()),
            "version-name" => val(n.to_string()),
            "creator-displayname" => val(escape(v.creator.as_deref().unwrap_or("")).into_owned()),
            "comment" => val(escape(v.comment.as_deref().unwrap_or("")).into_owned()),
            "getcontentlength" if !hist.collection => val(v.len.to_string()),
            "getlastmodified" => {
                unix_secs(v.created).map_or(Live::Absent, |s| val(format_http_date(s)))
            }
            "creationdate" => rfc3339(v.created).map_or(Live::Absent, val),
            "getcontenttype" if !hist.collection => {
                // The content type of the file the version came from, by any of its names.
                let vcr_path = self.versions.with(|m| {
                    m.vcrs
                        .iter()
                        .find(|(_, x)| x.history == h)
                        .map(|(p, _)| p.clone())
                });
                let ct = vcr_path.map_or_else(
                    || "application/octet-stream".to_owned(),
                    |p| self.content_type(&p),
                );
                val(escape(&ct).into_owned())
            }
            "getetag" => val(escape(&format!("\"v{h:x}-{n}\"")).into_owned()),
            "predecessor-set" => val(v
                .preds
                .iter()
                .map(|p| self.href_xml(&self.version_url(h, *p)))
                .collect()),
            "successor-set" => val(hist
                .successors(n)
                .into_iter()
                .map(|p| self.href_xml(&self.version_url(h, p)))
                .collect()),
            "checkout-set" => {
                let (vcr_paths, working_ids): (Vec<DavPath>, Vec<u64>) = self.versions.with(|m| {
                    let vp = m
                        .vcrs
                        .iter()
                        .filter(|(_, x)| x.history == h && x.checked_out == Some(n))
                        .map(|(p, _)| p.clone())
                        .collect();
                    let wi = m
                        .working
                        .values()
                        .filter(|w| w.history == h && w.base == n)
                        .map(|w| w.id)
                        .collect();
                    (vp, wi)
                });
                let mut s = String::new();
                for p in &vcr_paths {
                    if !self.hidden(p) && self.can_read(call, p) {
                        let dir = self.fs.metadata(p).is_ok_and(|m| m.is_dir);
                        s.push_str(&self.href_xml(&self.href(p, dir)));
                    }
                }
                for id in working_ids {
                    if self.meta_owner_readable(call, &Res::Working(id)) {
                        s.push_str(&self.href_xml(&self.res_href(&Res::Working(id))));
                    }
                }
                val(s)
            }
            "label-name-set" => val(v
                .labels
                .iter()
                .map(|l| format!("<D:label-name>{}</D:label-name>", escape(l)))
                .collect()),
            "version-history" => val(self.href_xml(&self.res_href(&Res::History(h)))),
            "activity-set" => val(v
                .activity
                .iter()
                .map(|a| self.href_xml(&self.res_href(&Res::Activity(a.clone()))))
                .collect()),
            "version-controlled-binding-set" => match &v.members {
                None => Live::Absent,
                Some(ms) => {
                    let coll_paths = self.versions.vcr_paths(h);
                    let direct_coll = coll_paths.contains(&call.path);
                    val(ms
                        .iter()
                        .filter(|(name, mh)| {
                            if self.hide.as_ref().is_some_and(|f| f(name)) {
                                return false;
                            }
                            if !self.meta_owner_readable(call, &Res::History(*mh)) {
                                return false;
                            }
                            if direct_coll {
                                call.path
                                    .join(name)
                                    .is_some_and(|mp| !self.hidden(&mp) && self.can_read(call, &mp))
                            } else if !coll_paths.is_empty() {
                                coll_paths.iter().any(|cp| {
                                    self.can_read(call, cp)
                                        && cp.join(name).is_some_and(|mp| {
                                            !self.hidden(&mp) && self.can_read(call, &mp)
                                        })
                                })
                            } else {
                                true
                            }
                        })
                        .map(|(name, mh)| {
                            format!(
                                "<D:version-controlled-binding><D:binding-name>{}</D:binding-name><D:version-history>{}</D:version-history></D:version-controlled-binding>",
                                escape(name),
                                self.href_xml(&self.res_href(&Res::History(*mh)))
                            )
                        })
                        .collect())
                }
            },
            _ => {
                let _ = call;
                Live::Absent
            }
        }
    }

    /// A live property of a resource that is not a file system's.
    pub(crate) fn res_live(&self, call: &Call<'_>, r: &Res, local: &str, now: Instant) -> Live {
        let val = Live::Value;
        // Properties every kind has.
        match local {
            "supported-method-set" => {
                return val(methods_of(r)
                    .iter()
                    .map(|m| format!("<D:supported-method name=\"{m}\"/>"))
                    .collect());
            }
            "supported-report-set" => {
                if let Res::Fs(p, _) = r {
                    // Only version-controlled resources answer version-tree.
                    let vc = self.versions.vcr(p).is_some();
                    return val(reports_of(r)
                        .iter()
                        .filter(|x| **x != "version-tree" || vc)
                        .map(|x| format!("<D:supported-report><D:report><D:{x}/></D:report></D:supported-report>"))
                        .collect());
                }
                return val(reports_of(r)
                    .iter()
                    .map(|x| {
                        format!(
                            "<D:supported-report><D:report><D:{x}/></D:report></D:supported-report>"
                        )
                    })
                    .collect());
            }
            "supported-live-property-set" => {
                let mut names: Vec<&str> = names_of(r).to_vec();
                if let Res::Fs(..) = r {
                    names = crate::dav::all_live_names();
                }
                return val(names
                    .iter()
                    .map(|n| format!("<D:supported-live-property><D:prop><D:{n}/></D:prop></D:supported-live-property>"))
                    .collect());
            }
            "current-user-principal" => {
                return val(match &call.user {
                    Some(u) => self.href_xml(&acl::user_href(&self.principals, u)),
                    None => "<D:unauthenticated/>".to_owned(),
                });
            }
            "principal-collection-set" => return val(self.href_xml(&self.principals)),
            _ => {}
        }
        match r {
            Res::Fs(p, m) => self.live_value(call, local, p, m, now),
            Res::MetaRoot | Res::Histories | Res::Activities => match local {
                "resourcetype" => val("<D:collection/>".to_owned()),
                "displayname" => val(match r {
                    Res::Histories => "version histories",
                    Res::Activities => "activities",
                    _ => "versioning",
                }
                .to_owned()),
                _ => Live::Absent,
            },
            Res::History(h) => {
                let Some(hist) = self.versions.history(*h) else {
                    return Live::Absent;
                };
                match local {
                    "resourcetype" => val("<D:version-history/>".to_owned()),
                    "displayname" => val(format!("history {h}")),
                    "version-set" => val(hist
                        .versions
                        .iter()
                        .map(|v| self.href_xml(&self.version_url(*h, v.n)))
                        .collect()),
                    "root-version" => val(self.href_xml(&self.version_url(*h, 1))),
                    "creationdate" => hist
                        .versions
                        .first()
                        .and_then(|v| rfc3339(v.created))
                        .map_or(Live::Absent, val),
                    _ => Live::Absent,
                }
            }
            Res::Version(h, n) => self.version_value(call, *h, *n, local),
            Res::Working(w) => {
                let Some(wk) = self.versions.working(*w) else {
                    return Live::Absent;
                };
                let len = self.versions.read(Key::Working(*w)).map_or(0, |c| match c {
                    crate::fs::Content::Bytes(b) => b.len() as u64,
                    crate::fs::Content::File { len, .. } => len,
                });
                match local {
                    "resourcetype" => val(String::new()),
                    "checked-out" | "predecessor-set" => {
                        val(self.href_xml(&self.version_url(wk.history, wk.base)))
                    }
                    "version-history" => {
                        val(self.href_xml(&self.res_href(&Res::History(wk.history))))
                    }
                    "activity-set" => val(wk
                        .activity
                        .iter()
                        .map(|a| self.href_xml(&self.res_href(&Res::Activity(a.clone()))))
                        .collect()),
                    "getcontentlength" => val(len.to_string()),
                    "getlastmodified" => {
                        unix_secs(wk.created).map_or(Live::Absent, |s| val(format_http_date(s)))
                    }
                    "getcontenttype" => val("application/octet-stream".to_owned()),
                    "getetag" => val(escape(&format!("\"w{w:x}-{len}\"")).into_owned()),
                    _ => Live::Absent,
                }
            }
            Res::Activity(a) => {
                let model = self.versions.model();
                let Some(act) = model.activities.get(a) else {
                    return Live::Absent;
                };
                match local {
                    "resourcetype" => val("<D:activity/>".to_owned()),
                    "displayname" => val(escape(a).into_owned()),
                    "creationdate" => rfc3339(act.created).map_or(Live::Absent, val),
                    "creator-displayname" => {
                        val(escape(act.creator.as_deref().unwrap_or("")).into_owned())
                    }
                    "activity-version-set" => {
                        let mut s = String::new();
                        for h in model.histories.values() {
                            for v in &h.versions {
                                if v.activity.as_deref() == Some(a.as_str()) {
                                    s.push_str(&self.href_xml(&self.version_url(h.id, v.n)));
                                }
                            }
                        }
                        val(s)
                    }
                    "activity-checkout-set" => {
                        let mut s = String::new();
                        for (p, x) in &model.vcrs {
                            if x.checked_out.is_some()
                                && x.activity.as_deref() == Some(a.as_str())
                                && self.can_read(call, p)
                            {
                                let dir = self.fs.metadata(p).is_ok_and(|m| m.is_dir);
                                s.push_str(&self.href_xml(&self.href(p, dir)));
                            }
                        }
                        for w in model.working.values() {
                            if w.activity.as_deref() == Some(a.as_str())
                                && self.meta_owner_readable(call, &Res::Working(w.id))
                            {
                                s.push_str(&self.href_xml(&self.res_href(&Res::Working(w.id))));
                            }
                        }
                        val(s)
                    }
                    "subactivity-set" | "current-workspace-set" => val(String::new()),
                    _ => Live::Absent,
                }
            }
            Res::Vcc(v) => {
                let Some(vcc) = self.versions.vcc(*v) else {
                    return Live::Absent;
                };
                let latest = self.res_href(&Res::Baseline(*v, vcc.latest()));
                match local {
                    "resourcetype" => val(String::new()),
                    "checked-in" if !vcc.checked_out => val(self.href_xml(&latest)),
                    "checked-out" if vcc.checked_out => val(self.href_xml(&latest)),
                    "baseline-controlled-collection" => {
                        val(self.href_xml(&self.href(&vcc.root, true)))
                    }
                    _ => Live::Absent,
                }
            }
            Res::Baseline(v, n) => {
                let Some(vcc) = self.versions.vcc(*v) else {
                    return Live::Absent;
                };
                let Some(b) = vcc.get(*n) else {
                    return Live::Absent;
                };
                match local {
                    "resourcetype" => val(String::new()),
                    "version-name" => val(n.to_string()),
                    "creationdate" => rfc3339(b.created).map_or(Live::Absent, val),
                    "getlastmodified" => {
                        unix_secs(b.created).map_or(Live::Absent, |s| val(format_http_date(s)))
                    }
                    "baseline-collection" => {
                        val(self.href_xml(&self.res_href(&Res::Tree(*v, *n, DavPath::root()))))
                    }
                    "predecessor-set" => val(if *n > 1 {
                        self.href_xml(&self.res_href(&Res::Baseline(*v, n - 1)))
                    } else {
                        String::new()
                    }),
                    "successor-set" => val(if vcc.get(n + 1).is_some() {
                        self.href_xml(&self.res_href(&Res::Baseline(*v, n + 1)))
                    } else {
                        String::new()
                    }),
                    "version-history" => val(self.href_xml(&self.res_href(&Res::Vcc(*v)))),
                    _ => Live::Absent,
                }
            }
            Res::Tree(v, n, rel) => match self.tree_entry(*v, *n, rel) {
                Some((h, x)) => {
                    let coll = self.versions.history(h).is_some_and(|y| y.collection);
                    match local {
                        "resourcetype" => val(if coll {
                            "<D:collection/>".to_owned()
                        } else {
                            String::new()
                        }),
                        "checked-in" => val(self.href_xml(&self.version_url(h, x))),
                        _ => self.version_value(call, h, x, local),
                    }
                }
                None => match local {
                    "resourcetype" => val("<D:collection/>".to_owned()),
                    _ => Live::Absent,
                },
            },
            Res::Principals => match local {
                "resourcetype" => val("<D:collection/>".to_owned()),
                "displayname" => val("principals".to_owned()),
                _ => Live::Absent,
            },
            Res::Principal(name) => self.principal_value(name, local),
        }
    }

    /// One `DAV:response` for `r` with the properties `find` asks for.
    pub(crate) fn write_res(
        &self,
        s: &mut String,
        call: &Call<'_>,
        r: &Res,
        find: &Find,
        now: Instant,
    ) {
        if let Res::Fs(p, m) = r {
            return self.write_response(s, call, p, m, find, now);
        }
        let dead = self
            .res_dead_key(r)
            .map(|k| self.props.get(&k))
            .unwrap_or_default();
        let mut groups: [(u16, String); 3] = [
            (200, String::new()),
            (403, String::new()),
            (404, String::new()),
        ];
        let dav_prop = |out: &mut String, local: &str, value: &str| {
            if value.is_empty() {
                let _ = write!(out, "<D:{local}/>");
            } else {
                let _ = write!(out, "<D:{local}>{value}</D:{local}>");
            }
        };
        let wanted: Vec<Name> = match find {
            Find::Prop(p) => p.clone(),
            _ => names_of(r).iter().map(|l| Name::new(DAV, *l)).collect(),
        };
        let names_only = matches!(find, Find::PropName);
        for n in &wanted {
            let live = if n.ns == DAV {
                self.res_live(call, r, &n.local, now)
            } else {
                Live::Absent
            };
            match live {
                Live::Value(v) => {
                    dav_prop(&mut groups[0].1, &n.local, if names_only { "" } else { &v });
                }
                Live::Forbidden => dav_prop(&mut groups[1].1, &n.local, ""),
                Live::Absent => {
                    if let Some(d) = dead.iter().find(|d| d.name == *n) {
                        xml::write_element(&mut groups[0].1, d, "");
                    } else if matches!(find, Find::Prop(_)) {
                        if n.ns == DAV {
                            dav_prop(&mut groups[2].1, &n.local, "");
                        } else {
                            xml::write_element(&mut groups[2].1, &Element::new(n.clone()), "");
                        }
                    }
                }
            }
        }
        if !matches!(find, Find::Prop(_)) {
            for d in &dead {
                if names_only {
                    xml::write_element(&mut groups[0].1, &Element::new(d.name.clone()), "");
                } else {
                    xml::write_element(&mut groups[0].1, d, "");
                }
            }
        }
        let _ = write!(
            s,
            "<D:response><D:href>{}</D:href>",
            escape(&self.res_href(r))
        );
        for (code, props) in &groups {
            if !props.is_empty() || (*code == 200 && !matches!(find, Find::Prop(_))) {
                let _ = write!(
                    s,
                    "<D:propstat><D:prop>{props}</D:prop><D:status>{}</D:status></D:propstat>",
                    status_line(*code)
                );
            }
        }
        s.push_str("</D:response>");
    }

    /// Whether `call` may read the resource an expansion target names.
    fn can_read_expansion(&self, call: &Call<'_>, r: &Res) -> bool {
        match r {
            Res::Fs(p, _) => !self.hidden(p) && self.need(call, p, Privilege::Read).is_ok(),
            _ => {
                self.need(call, &DavPath::root(), Privilege::Read).is_ok()
                    && self.need_meta_target(call, r, false).is_ok()
            }
        }
    }

    /// RFC 3253's `DAV:expand-property` for `r`: the properties `spec` names, each `DAV:href`
    /// in a value that `spec` expands replaced by a response for the resource it names.
    pub(crate) fn expand(
        &self,
        call: &Call<'_>,
        r: &Res,
        spec: &Element,
        depth: usize,
        left: &mut usize,
        active: &mut Vec<(String, String)>,
    ) -> Option<String> {
        let key = (self.res_href(r), spec.name.local.clone());
        if *left == 0 || active.contains(&key) {
            return None;
        }
        *left -= 1;
        active.push(key);
        let now = Instant::now();
        let mut ok = String::new();
        let mut missing = String::new();
        for p in spec.elements().filter(|e| e.is(DAV, "property")) {
            let attr = |n: &str| {
                p.attrs
                    .iter()
                    .find(|(k, _)| k.local == n && k.ns.is_empty())
                    .map(|(_, v)| v.clone())
            };
            let Some(local) = attr("name") else { continue };
            let ns = attr("namespace").unwrap_or_else(|| DAV.to_owned());
            let name = Name::new(ns.clone(), local.clone());
            let value = if ns == DAV {
                match self.res_live(call, r, &local, now) {
                    Live::Value(v) => Some(v),
                    _ => None,
                }
            } else {
                None
            }
            .or_else(|| {
                let key = self.res_dead_key(r)?;
                self.props
                    .get(&key)
                    .into_iter()
                    .find(|e| e.name == name)
                    .map(|e| {
                        let mut s = String::new();
                        for c in &e.children {
                            if let xml::Node::Element(x) = c {
                                xml::write_element(&mut s, x, "");
                            } else if let xml::Node::Text(t) = c {
                                s.push_str(&escape(t));
                            }
                        }
                        s
                    })
            });
            let Some(mut value) = value else {
                if ns == DAV {
                    let _ = write!(missing, "<D:{local}/>");
                } else {
                    xml::write_element(&mut missing, &Element::new(name), "");
                }
                continue;
            };
            if p.elements().any(|e| e.is(DAV, "property")) && depth < 8 {
                // Each href becomes the response of what it names.
                let mut out = String::new();
                let mut rest = value.as_str();
                while let Some(at) = rest.find("<D:href>") {
                    out.push_str(&rest[..at]);
                    let after = &rest[at + 8..];
                    let Some(end) = after.find("</D:href>") else {
                        break;
                    };
                    let href = xml_unescape(&after[..end]);
                    match self.res_of_href(call.req, &href) {
                        Some(target) => {
                            if !self.can_read_expansion(call, &target) {
                                let _ = write!(
                                    out,
                                    "<D:response><D:href>{}</D:href><D:status>{}</D:status></D:response>",
                                    escape(&href),
                                    status_line(403)
                                );
                            } else {
                                match self.expand(call, &target, p, depth + 1, left, active) {
                                    Some(v) => out.push_str(&v),
                                    None => {
                                        active.pop();
                                        return None;
                                    }
                                }
                            }
                        }
                        None => {
                            let _ = write!(
                                out,
                                "<D:response><D:href>{}</D:href><D:status>{}</D:status></D:response>",
                                escape(&href),
                                status_line(404)
                            );
                        }
                    }
                    rest = &after[end + 9..];
                }
                out.push_str(rest);
                value = out;
            }
            if ns == DAV {
                let _ = write!(ok, "<D:{local}>{value}</D:{local}>");
            } else {
                let _ = write!(ok, "<{local} xmlns=\"{}\">{value}</{local}>", escape(&ns));
            }
        }
        let mut s = format!("<D:response><D:href>{}</D:href>", escape(&self.res_href(r)));
        for (props, code) in [(ok, 200), (missing, 404)] {
            if !props.is_empty() {
                let _ = write!(
                    s,
                    "<D:propstat><D:prop>{props}</D:prop><D:status>{}</D:status></D:propstat>",
                    status_line(code)
                );
            }
        }
        s.push_str("</D:response>");
        active.pop();
        Some(s)
    }

    /// Reads of the versioning namespace need `DAV:read` on the root, changes
    /// `DAV:write-content` there.
    pub(crate) fn need_meta(
        &self,
        call: &Call<'_>,
        write: bool,
    ) -> Result<(), crate::dav::Refusal> {
        self.need(
            call,
            &DavPath::root(),
            if write {
                Privilege::WriteContent
            } else {
                Privilege::Read
            },
        )
    }

    /// The versioning namespace has a second ACL gate on every file, history, baseline tree
    /// entry and working resource it names. The namespace root check alone would let a
    /// descendant deny ACE be bypassed.
    pub(crate) fn need_meta_target(
        &self,
        call: &Call<'_>,
        r: &Res,
        write: bool,
    ) -> Result<(), crate::dav::Refusal> {
        let paths = self.meta_owner_paths(r);
        if paths.is_empty() {
            return Ok(());
        }
        let privilege = if write {
            Privilege::WriteContent
        } else {
            Privilege::Read
        };
        if matches!(r, Res::Baseline(..)) {
            // A baseline is a configuration of the whole tree: reading or copying it names
            // every member, so every member's ACL must allow the request.
            for path in &paths {
                self.need(call, path, privilege)?;
            }
            return Ok(());
        }
        let mut first_err = None;
        for path in &paths {
            match self.need(call, path, privilege) {
                Ok(()) => return Ok(()),
                Err(e) => first_err = first_err.or(Some(e)),
            }
        }
        Err(first_err.expect("a non-empty owner list has an error"))
    }

    /// Whether the requester may read a versioning namespace child (used to keep denied
    /// histories out of a collection PROPFIND).
    pub(crate) fn meta_owner_readable(&self, call: &Call<'_>, r: &Res) -> bool {
        let paths = self.meta_owner_paths(r);
        paths.is_empty()
            || paths
                .iter()
                .any(|p| self.need(call, p, Privilege::Read).is_ok())
    }

    fn meta_owner_paths(&self, r: &Res) -> Vec<DavPath> {
        match r {
            Res::History(h) | Res::Version(h, _) => self.versions.vcr_paths(*h),
            Res::Working(w) => self
                .versions
                .working(*w)
                .map_or_else(Vec::new, |wk| self.versions.vcr_paths(wk.history)),
            Res::Vcc(v) => self
                .versions
                .vcc(*v)
                .map_or_else(Vec::new, |vcc| vec![vcc.root]),
            Res::Baseline(v, n) => {
                let Some(vcc) = self.versions.vcc(*v) else {
                    return Vec::new();
                };
                let Some(base) = vcc.get(*n) else {
                    return Vec::new();
                };
                let mut paths: Vec<DavPath> = base
                    .entries
                    .iter()
                    .filter_map(|(rel, _, _)| meta_under(&vcc.root, rel))
                    .collect();
                paths.push(vcc.root.clone());
                paths
            }
            Res::Tree(v, _, rel) => self
                .versions
                .vcc(*v)
                .and_then(|vcc| meta_under(&vcc.root, rel))
                .into_iter()
                .collect(),
            _ => Vec::new(),
        }
    }
}

fn meta_under(root: &DavPath, rel: &DavPath) -> Option<DavPath> {
    if rel.is_root() {
        return Some(root.clone());
    }
    let mut path = root.clone();
    for segment in rel.segments() {
        path = path.join(segment)?;
    }
    Some(path)
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#13;", "\r")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meta_paths() {
        let p = |s: &str| DavPath::parse(s, "").unwrap();
        assert!(matches!(parse_meta(&p("/.webdav")), Some(MetaPath::Root)));
        assert!(matches!(
            parse_meta(&p("/.webdav/history/3/2")),
            Some(MetaPath::Version(3, 2))
        ));
        assert!(matches!(
            parse_meta(&p("/.webdav/working/9")),
            Some(MetaPath::Working(9))
        ));
        assert!(
            matches!(parse_meta(&p("/.webdav/activity/fix")), Some(MetaPath::Activity(a)) if a == "fix")
        );
        assert!(matches!(
            parse_meta(&p("/.webdav/baseline/1/2/tree/a/b")),
            Some(MetaPath::Tree(1, 2, r)) if r.as_str() == "/a/b"
        ));
        assert!(parse_meta(&p("/.webdav/history/x")).is_none());
        assert!(parse_meta(&p("/other")).is_none());
        assert!(is_meta(&p("/.webdav/x")) && !is_meta(&p("/x/.webdav")));
        assert_eq!(meta_path(&["history", "1"]).as_str(), "/.webdav/history/1");
        assert_eq!(xml_unescape("a&amp;b&lt;"), "a&b<");
    }
}
