//! Principal resources (RFC 3744 section 2) and the access-control reports (section 9):
//! `DAV:acl-principal-prop-set`, `DAV:principal-match`, `DAV:principal-property-search` and
//! `DAV:principal-search-property-set`.
//!
//! Principals live at `<principals>/<name>` (default `/principals/`), outside the tree the
//! file system serves: the users and groups of the [`Directory`](crate::Directory), and the
//! user making the request.

use std::fmt::Write as _;
use std::time::Instant;

use akio_http::{Request, Response};

use crate::acl::{self, Principal};
use crate::dav::{Call, Find, Inner, Live, dav_error, status, status_line, xml_head, xml_response};
use crate::path::DavPath;
use crate::res::Res;
use crate::xml::{self, DAV, Element, Name, escape};

impl Inner {
    /// The principal resource a raw request path names, if it is under the principals URL.
    pub(crate) fn principal_at(&self, raw: &str) -> Option<Res> {
        let base = self.principals.trim_end_matches('/');
        let rest = raw.strip_prefix(base)?;
        if rest.is_empty() || rest == "/" {
            return Some(Res::Principals);
        }
        let rest = rest.strip_prefix('/')?.trim_end_matches('/');
        let p = DavPath::parse(&format!("/{rest}"), "").ok()?;
        let segs: Vec<&str> = p.segments().collect();
        if segs.len() != 1 {
            return None;
        }
        Some(Res::Principal(segs[0].to_owned()))
    }

    /// The principals served: the directory's, and the requester.
    pub(crate) fn principal_names(&self, call: &Call<'_>) -> Vec<String> {
        let mut v = self.acls.directory.names();
        if let Some(u) = &call.user {
            if !v.contains(u) {
                v.push(u.clone());
            }
        }
        v
    }

    fn principal_known(&self, call: &Call<'_>, name: &str) -> bool {
        self.acls.directory.knows(name) || call.user.as_deref() == Some(name)
    }

    pub(crate) fn principal_value(&self, name: &str, local: &str) -> Live {
        let dir = &self.acls.directory;
        let href = |n: &str| {
            format!(
                "<D:href>{}</D:href>",
                escape(&acl::user_href(&self.principals, n))
            )
        };
        match local {
            "resourcetype" => Live::Value("<D:principal/>".to_owned()),
            "displayname" => Live::Value(
                escape(&dir.display(name).unwrap_or_else(|| name.to_owned())).into_owned(),
            ),
            "principal-URL" => Live::Value(href(name)),
            "alternate-URI-set" => Live::Value(String::new()),
            "group-member-set" if dir.is_group(name) => {
                Live::Value(dir.members(name).iter().map(|m| href(m)).collect())
            }
            "group-membership" => Live::Value(dir.parents(name).iter().map(|g| href(g)).collect()),
            _ => Live::Absent,
        }
    }

    /// A request for a principal resource; `None` when `req` is not one.
    pub(crate) fn principal_request(
        &self,
        req: &Request,
        peer: Option<std::net::IpAddr>,
    ) -> Option<Response> {
        let r = self.principal_at(req.path())?;
        let user = match self.user_of(req, peer) {
            Ok(u) => u,
            Err(resp) => return Some(*resp),
        };
        let call = Call {
            req,
            path: DavPath::root(),
            user,
            version: None,
            tokens: Vec::new(),
            foreign: false,
            label: None,
        };
        if let Err(resp) = self.need(&call, &DavPath::root(), acl::Privilege::Read) {
            return Some(*resp);
        }
        if let Res::Principal(n) = &r {
            if !self.principal_known(&call, n) {
                return Some(status(404));
            }
        }
        Some(match req.method.as_str() {
            "OPTIONS" => crate::dav::options(),
            "GET" | "HEAD" => self.res_get(&call, &r),
            "PROPFIND" => self.res_propfind(&call, &r),
            "REPORT" => self.res_report(&call, &r),
            _ => status(405).header("allow", "OPTIONS, GET, HEAD, PROPFIND, REPORT"),
        })
    }

    /// Whether principal `p` (from an ACE, or `name` of a principal resource) is the
    /// requester or one of the requester's groups.
    fn is_me(&self, call: &Call<'_>, name: &str) -> bool {
        match &call.user {
            Some(u) => u == name || self.acls.directory.groups_of(u).iter().any(|g| g == name),
            None => false,
        }
    }

    /// `DAV:acl-principal-prop-set`: the principals the resource's ACL names, with the
    /// properties asked for.
    pub(crate) fn acl_principal_prop_set(
        &self,
        call: &Call<'_>,
        r: &Res,
        body: &Element,
    ) -> Response {
        let Res::Fs(path, _) = r else {
            return dav_error(403, "<D:supported-report/>");
        };
        if let Err(resp) = self.need(call, path, acl::Privilege::ReadAcl) {
            return *resp;
        }
        let find = match body.child(DAV, "prop") {
            Some(p) => Find::Prop(p.elements().map(|e| e.name.clone()).collect()),
            None => Find::AllProp,
        };
        let mut names: Vec<String> = Vec::new();
        for (ace, _) in self.acls.effective(path) {
            if let Principal::User(n) | Principal::Group(n) = &ace.principal {
                if !names.contains(n) {
                    names.push(n.clone());
                }
            }
        }
        let now = Instant::now();
        let mut s = xml_head();
        s.push_str("<D:multistatus xmlns:D=\"DAV:\">");
        for n in names {
            self.write_res(&mut s, call, &Res::Principal(n), &find, now);
        }
        s.push_str("</D:multistatus>");
        xml_response(207, s)
    }

    /// `DAV:principal-match`: on the principal collection with `DAV:self`, the requester's
    /// principals; on a collection with `DAV:principal-property` (`DAV:owner`), the members
    /// the requester owns.
    pub(crate) fn principal_match(&self, call: &Call<'_>, r: &Res, body: &Element) -> Response {
        let find = match body.child(DAV, "prop") {
            Some(p) => Find::Prop(p.elements().map(|e| e.name.clone()).collect()),
            None => Find::Prop(Vec::new()),
        };
        let now = Instant::now();
        let mut hits: Vec<Res> = Vec::new();
        let mut cut = false;
        if body.child(DAV, "self").is_some() {
            match r {
                Res::Principals => {
                    for n in self.principal_names(call) {
                        if self.is_me(call, &n) {
                            hits.push(Res::Principal(n));
                        }
                    }
                }
                Res::Fs(..) => {}
                _ => return dav_error(403, "<D:supported-report/>"),
            }
        } else if let Some(pp) = body.child(DAV, "principal-property") {
            if pp.child(DAV, "owner").is_none() {
                return dav_error(403, "<D:supported-report/>");
            }
            let Res::Fs(path, meta) = r else {
                return dav_error(403, "<D:supported-report/>");
            };
            let mut found = vec![(path.clone(), meta.clone())];
            if meta.is_dir {
                self.walk_upto(
                    call,
                    path,
                    usize::MAX,
                    &mut found,
                    self.max_responses.saturating_add(1),
                );
            }
            cut = found.len() > self.max_responses;
            if cut {
                found.truncate(self.max_responses);
            }
            for (p, m) in found.into_iter().skip(1) {
                if !self.can_read(call, &p) {
                    continue;
                }
                if self.acls.owner(&p).is_some_and(|o| self.is_me(call, &o)) {
                    hits.push(Res::Fs(p, m));
                }
            }
        } else {
            return status(400);
        }
        let mut s = xml_head();
        s.push_str("<D:multistatus xmlns:D=\"DAV:\">");
        for h in &hits {
            self.write_res(&mut s, call, h, &find, now);
        }
        if cut {
            let collection = self.fs.metadata(&call.path).is_ok_and(|m| m.is_dir);
            let _ = write!(
                s,
                "<D:response><D:href>{}</D:href><D:status>{}</D:status></D:response>",
                escape(&self.href(&call.path, collection)),
                status_line(507)
            );
        }
        s.push_str("</D:multistatus>");
        xml_response(207, s)
    }

    /// `DAV:principal-property-search`: principals whose properties hold the strings given
    /// (all conditions, or any with `test="anyof"`), ignoring case.
    pub(crate) fn principal_property_search(
        &self,
        call: &Call<'_>,
        r: &Res,
        body: &Element,
    ) -> Response {
        if !crate::res::reports_of(r).contains(&"principal-property-search") {
            return dav_error(403, "<D:supported-report/>");
        }
        if let Err(resp) = self.need(call, &DavPath::root(), acl::Privilege::Read) {
            return *resp;
        }
        let anyof = body
            .attrs
            .iter()
            .any(|(n, v)| n.local == "test" && v == "anyof");
        let mut conds: Vec<(Vec<Name>, String)> = Vec::new();
        for ps in body.elements().filter(|e| e.is(DAV, "property-search")) {
            let Some(props) = ps.child(DAV, "prop") else {
                return status(400);
            };
            let Some(m) = ps.child(DAV, "match") else {
                return status(400);
            };
            conds.push((
                props.elements().map(|e| e.name.clone()).collect(),
                m.text_deep().to_lowercase(),
            ));
        }
        if conds.is_empty() {
            return status(400);
        }
        let find = match body.child(DAV, "prop") {
            Some(p) => Find::Prop(p.elements().map(|e| e.name.clone()).collect()),
            None => Find::Prop(vec![Name::new(DAV, "displayname")]),
        };
        let now = Instant::now();
        let mut s = xml_head();
        s.push_str("<D:multistatus xmlns:D=\"DAV:\">");
        for n in self.principal_names(call) {
            let r = Res::Principal(n);
            let hit = |(props, m): &(Vec<Name>, String)| {
                props.iter().any(|p| {
                    p.ns == DAV
                        && matches!(self.res_live(call, &r, &p.local, now), Live::Value(v)
                            if xml_text(&v).to_lowercase().contains(m.as_str()))
                })
            };
            let ok = if anyof {
                conds.iter().any(hit)
            } else {
                conds.iter().all(hit)
            };
            if ok {
                self.write_res(&mut s, call, &r, &find, now);
            }
        }
        s.push_str("</D:multistatus>");
        xml_response(207, s)
    }

    /// `DAV:principal-search-property-set`: what `principal-property-search` searches.
    pub(crate) fn principal_search_property_set() -> Response {
        let mut s = xml_head();
        s.push_str("<D:principal-search-property-set xmlns:D=\"DAV:\">");
        for (p, d) in [("displayname", "Name"), ("principal-URL", "URL")] {
            let _ = write!(
                s,
                "<D:principal-search-property><D:prop><D:{p}/></D:prop><D:description xml:lang=\"en\">{d}</D:description></D:principal-search-property>"
            );
        }
        s.push_str("</D:principal-search-property-set>");
        xml_response(200, s)
    }
}

/// The text of an XML fragment, tags dropped.
fn xml_text(v: &str) -> String {
    match xml::parse(format!("<x xmlns:D=\"DAV:\">{v}</x>").as_bytes()) {
        Ok(e) => e.text_deep(),
        Err(_) => v.to_owned(),
    }
}
