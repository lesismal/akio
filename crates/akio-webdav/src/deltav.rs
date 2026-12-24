//! RFC 3253's methods and reports: version control (`VERSION-CONTROL`, `CHECKOUT`, `CHECKIN`,
//! `UNCHECKOUT`, `REPORT DAV:version-tree` and `DAV:expand-property`), version histories
//! (`DAV:locate-by-history`), workspaces (`MKWORKSPACE`), `UPDATE`, `LABEL`, working
//! resources, `MERGE`, baselines (`BASELINE-CONTROL`, `DAV:compare-baseline`), activities
//! (`MKACTIVITY`) and version-controlled collections; and the requests for the resources of
//! the versioning namespace (see [`res`](crate::res)).

use std::fmt::Write as _;
use std::io;
use std::sync::Arc;
use std::time::Instant;

use akio_http::Response;

use crate::acl::Privilege;
use crate::dav::{
    Call, Depth, Find, Inner, Live, Refusal, dav_error, io_status, options, refuse, status,
    status_line, xml_head, xml_response,
};
use crate::fs::Content;
use crate::path::DavPath;
use crate::props::{MAX_PROPPATCH_OPS, Patch};
use crate::res::{MetaPath, Res, parse_meta};
use crate::version::{
    ActivityCreate, BindError, CheckoutError, Key, LabelError, LabelOp, NewVersion, RemoveActivity,
    Vcr, WorkingError, bytes_of,
};
use crate::xml::{self, DAV, Element, Name, escape};

fn body_xml(call: &Call<'_>) -> Result<Option<Element>, Refusal> {
    if call.req.body.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    xml::parse(&call.req.body)
        .map(Some)
        .map_err(|_| refuse(400))
}

fn hrefs_in(el: &Element) -> Vec<String> {
    el.elements()
        .filter(|e| e.is(DAV, "href"))
        .map(|e| e.text_deep().trim().to_owned())
        .collect()
}

fn pre(code: u16, name: &str) -> Response {
    dav_error(code, &format!("<D:{name}/>"))
}

fn multistatus_ok(hrefs: &[String]) -> Response {
    let mut s = xml_head();
    s.push_str("<D:multistatus xmlns:D=\"DAV:\">");
    for h in hrefs {
        let _ = write!(
            s,
            "<D:response><D:href>{}</D:href><D:status>{}</D:status></D:response>",
            escape(h),
            status_line(200)
        );
    }
    s.push_str("</D:multistatus>");
    xml_response(207, s)
}

impl Inner {
    // --- Helpers -----------------------------------------------------------------------------

    /// The version-controlled members of the collection at `path`: name and history.
    fn members_of(&self, path: &DavPath) -> Vec<(String, u64)> {
        let mut out = Vec::new();
        if let Ok(mut names) = self.fs.read_dir(path) {
            names.sort();
            for n in names {
                if let Some(c) = path.join(&n) {
                    if let Some(v) = self.versions.vcr(&c) {
                        out.push((n, v.history));
                    }
                }
            }
        }
        out
    }

    /// Writes version `n` of `h` into the file at `path`, streamed where the file system
    /// can.
    fn write_version_to(&self, path: &DavPath, h: u64, n: u32) -> io::Result<()> {
        let content = self.versions.read(Key::Version(h, n))?;
        match self.fs.create_writer(path)? {
            Some(mut w) => {
                match content {
                    Content::Bytes(b) => w.write(&b)?,
                    Content::File { mut file, .. } => {
                        let mut buf = vec![0u8; 256 << 10];
                        loop {
                            let k = io::Read::read(&mut file, &mut buf)?;
                            if k == 0 {
                                break;
                            }
                            w.write(&buf[..k])?;
                        }
                    }
                }
                w.commit()
            }
            None => self.fs.write(path, &bytes_of(content)?),
        }
    }

    /// Makes `path` the version-controlled resource of version `n` of `h`: the content (a
    /// file) or the collection made, and the VCR bound. Missing ancestors are made too.
    #[allow(clippy::result_large_err)]
    fn materialize(&self, call: &Call<'_>, path: &DavPath, h: u64, n: u32) -> Result<(), Response> {
        self.materialize_inner(call, path, h, n, false)
    }

    #[allow(clippy::result_large_err)]
    fn materialize_inner(
        &self,
        call: &Call<'_>,
        path: &DavPath,
        h: u64,
        n: u32,
        unique_in_workspace: bool,
    ) -> Result<(), Response> {
        let coll = self
            .versions
            .history(h)
            .ok_or_else(|| status(404))?
            .collection;
        let existed = self.fs.metadata(path).ok();
        if let Some(meta) = &existed {
            self.need_target_write(call, path, meta.is_dir)?;
        }
        let mut missing = Vec::new();
        let mut at = path.parent();
        while let Some(p) = at {
            if self.fs.metadata(&p).is_ok() {
                break;
            }
            missing.push(p.clone());
            at = p.parent();
        }
        for p in missing.into_iter().rev() {
            self.need_member_create(call, &p)?;
            self.fs.create_dir(&p).map_err(|e| status(io_status(&e)))?;
        }
        if existed.is_none() {
            self.need_member_create(call, path)?;
        }
        if coll {
            if self.fs.metadata(path).is_err() {
                self.fs
                    .create_dir(path)
                    .map_err(|e| status(io_status(&e)))?;
            }
        } else {
            self.write_version_to(path, h, n)
                .map_err(|e| status(io_status(&e)))?;
        }
        let bind = if unique_in_workspace {
            self.versions.bind_materialized_vcr_unique(path, h, n)
        } else {
            self.versions
                .bind_materialized_vcr(path, h, n)
                .ok_or(BindError::NotFound)
        };
        match bind {
            Ok(true) => self.set_owner(call, path),
            Ok(false) => {}
            Err(err) => {
                if existed.is_none() {
                    if coll {
                        let _ = self.fs.remove_dir(path);
                    } else {
                        let _ = self.fs.remove_file(path);
                    }
                }
                return Err(match err {
                    BindError::NotFound => status(404),
                    BindError::WorkspaceClash => pre(
                        409,
                        "one-version-controlled-resource-per-history-per-workspace",
                    ),
                });
            }
        }
        Ok(())
    }

    #[allow(clippy::result_large_err)]
    fn need_target_write(
        &self,
        call: &Call<'_>,
        path: &DavPath,
        is_dir: bool,
    ) -> Result<(), Response> {
        if let Err(r) = self.need(call, path, Privilege::WriteContent) {
            return Err(*r);
        }
        if let Err(root) = self.locks.check(path, is_dir, &call.tokens) {
            return Err(self.locked(&root));
        }
        Ok(())
    }

    #[allow(clippy::result_large_err)]
    fn need_member_create(&self, call: &Call<'_>, path: &DavPath) -> Result<(), Response> {
        if let Err(r) = self.need_parent(call, path, Privilege::Bind) {
            return Err(*r);
        }
        if let Err(root) = self
            .locks
            .check(path, false, &call.tokens)
            .and_then(|()| self.locks.check_member(path, &call.tokens))
        {
            return Err(self.locked(&root));
        }
        Ok(())
    }

    /// Reading a version's content to materialize it at `target` requires `DAV:read` on
    /// `target` before any owner change, plus read access to the source history (through an
    /// owning VCR, or the versioning namespace root when the history has no VCR left).
    fn need_version_read(
        &self,
        call: &Call<'_>,
        h: u64,
        n: u32,
        target: &DavPath,
    ) -> Result<(), Refusal> {
        self.need(call, target, Privilege::Read)?;
        if self.versions.vcr_paths(h).is_empty() {
            self.need_meta(call, false)?;
        } else {
            self.need_meta_target(call, &Res::Version(h, n), false)?;
        }
        Ok(())
    }

    /// Selects version `n` in the VCR at `path` (UPDATE): a file's content is replaced; a
    /// collection's version-controlled members follow the version's bindings.
    #[allow(clippy::result_large_err)]
    fn select_version(
        &self,
        call: &Call<'_>,
        path: &DavPath,
        h: u64,
        n: u32,
        updated: &mut Vec<String>,
    ) -> Result<(), Response> {
        let hist = self.versions.history(h).ok_or_else(|| status(404))?;
        let v = hist.get(n).ok_or_else(|| status(404))?;
        self.need_target_write(call, path, hist.collection)?;
        if let Some(members) = &v.members {
            let current = self.members_of(path);
            for (name, mh) in members {
                if current.iter().any(|(_, ch)| ch == mh) {
                    continue;
                }
                let Some(child) = path.join(name) else {
                    continue;
                };
                if self.fs.metadata(&child).is_ok() {
                    continue;
                }
                let latest = self.versions.history(*mh).map_or(1, |x| x.latest());
                self.need_version_read(call, *mh, latest, &child)
                    .map_err(|r| *r)?;
                self.materialize(call, &child, *mh, latest)?;
                updated.push(self.href(&child, false));
            }
            for (name, ch) in current {
                if members.iter().any(|(_, mh)| *mh == ch) {
                    continue;
                }
                if let Some(child) = path.join(&name) {
                    let dir = self.fs.metadata(&child).is_ok_and(|m| m.is_dir);
                    if let Err(r) = self.need_parent(call, &child, Privilege::Unbind) {
                        return Err(*r);
                    }
                    if let Err(root) = self
                        .locks
                        .check(&child, true, &call.tokens)
                        .and_then(|()| self.locks.check_member(&child, &call.tokens))
                    {
                        return Err(self.locked(&root));
                    }
                    let mut failed = Vec::new();
                    self.delete_tree(&child, dir, &mut failed);
                    updated.push(self.href(&child, dir));
                }
            }
        } else {
            self.write_version_to(path, h, n)
                .map_err(|e| status(io_status(&e)))?;
        }
        self.versions.update_vcr(path, |x| x.checked_in = n);
        let dir = hist.collection;
        updated.push(self.href(path, dir));
        Ok(())
    }

    fn activity_of(
        &self,
        call: &Call<'_>,
        el: Option<&Element>,
    ) -> Result<Option<String>, Refusal> {
        let Some(set) = el.and_then(|e| e.child(DAV, "activity-set")) else {
            return Ok(None);
        };
        let Some(href) = hrefs_in(set).into_iter().next() else {
            return Ok(None);
        };
        match self.res_of_href(call.req, &href) {
            Some(Res::Activity(a)) => Ok(Some(a)),
            _ => Err(Box::new(pre(409, "must-be-activity"))),
        }
    }

    fn vcr_checks(
        &self,
        call: &Call<'_>,
        deep: bool,
    ) -> Result<(Vcr, crate::version::History), Refusal> {
        if self.meta(&call.path).map_err(refuse)?.is_none() {
            return Err(refuse(404));
        }
        self.need(call, &call.path, Privilege::WriteContent)?;
        if let Err(root) = self.locks.check(&call.path, deep, &call.tokens) {
            return Err(Box::new(self.locked(&root)));
        }
        self.versions
            .of(&call.path)
            .ok_or_else(|| Box::new(pre(409, "must-be-version-controlled-resource")))
    }

    /// The live versioning properties of a file-system resource.
    pub(crate) fn vcr_live(
        &self,
        call: &Call<'_>,
        local: &str,
        path: &DavPath,
        is_dir: bool,
    ) -> Option<Live> {
        let href = |h: String| format!("<D:href>{}</D:href>", escape(&h));
        let v = self.versions.vcr(path);
        let val = |s: String| Some(Live::Value(s));
        match local {
            "checked-in" => match &v {
                Some(x) if x.checked_out.is_none() => {
                    val(href(self.version_url(x.history, x.checked_in)))
                }
                _ => Some(Live::Absent),
            },
            "checked-out" => match v
                .as_ref()
                .and_then(|x| x.checked_out.map(|b| (x.history, b)))
            {
                Some((h, b)) => val(href(self.version_url(h, b))),
                None => Some(Live::Absent),
            },
            "predecessor-set" => match v
                .as_ref()
                .and_then(|x| x.checked_out.map(|b| (x.history, b)))
            {
                Some((h, b)) => val(href(self.version_url(h, b))),
                None => Some(Live::Absent),
            },
            "version-history" => match &v {
                Some(x) => val(href(self.res_href(&Res::History(x.history)))),
                None => Some(Live::Absent),
            },
            "auto-version" => match &v {
                Some(_) if self.auto_version => val("<D:checkout-checkin/>".to_owned()),
                _ => Some(Live::Absent),
            },
            "merge-set" => match &v {
                Some(x) => val(x
                    .merge_set
                    .iter()
                    .map(|n| href(self.version_url(x.history, *n)))
                    .collect()),
                None => Some(Live::Absent),
            },
            "auto-merge-set" => match &v {
                Some(_) => val(String::new()),
                None => Some(Live::Absent),
            },
            "activity-set" => match v.as_ref().and_then(|x| x.activity.clone()) {
                Some(a) => val(href(self.res_href(&Res::Activity(a)))),
                None => Some(Live::Absent),
            },
            "workspace" => match self.versions.workspace_of(path) {
                Some(w) => val(href(self.href(&w, true))),
                None => Some(Live::Absent),
            },
            "workspace-checkout-set" if is_dir => {
                let checked_out: Option<Vec<DavPath>> = self.versions.with(|m| {
                    if !m.workspaces.contains(path) {
                        return None;
                    }
                    Some(
                        m.vcrs
                            .iter()
                            .filter(|(p, x)| x.checked_out.is_some() && path.contains(p))
                            .map(|(p, _)| p.clone())
                            .collect(),
                    )
                });
                let Some(checked_out) = checked_out else {
                    return Some(Live::Absent);
                };
                val(checked_out
                    .iter()
                    .filter(|p| !self.hidden(p) && self.can_read(call, p))
                    .map(|p| {
                        let d = self.fs.metadata(p).is_ok_and(|m| m.is_dir);
                        href(self.href(p, d))
                    })
                    .collect())
            }
            "version-controlled-configuration" if is_dir => match self.versions.vcc_of_root(path) {
                Some(c) => val(href(self.res_href(&Res::Vcc(c.id)))),
                None => Some(Live::Absent),
            },
            _ => None,
        }
    }

    // --- Requests for the versioning namespace -----------------------------------------------

    /// A request for a resource of the versioning namespace, or for `?version=N`.
    pub(crate) fn meta_dispatch(&self, call: &Call<'_>) -> Response {
        let method = call.req.method.as_str();
        let Some(r) = self.res_at(&call.path, call.version) else {
            if method == "MKACTIVITY" {
                return self.mkactivity(call);
            }
            return status(404);
        };
        let write = !matches!(method, "OPTIONS" | "GET" | "HEAD" | "PROPFIND" | "REPORT");
        let fs_path_read = call.version.is_some() && !write;
        let allowed = if fs_path_read {
            self.need(call, &call.path, Privilege::Read)
        } else {
            self.need_meta(call, write)
        };
        if let Err(resp) = allowed {
            return *resp;
        }
        if !fs_path_read {
            if let Err(resp) = self.need_meta_target(call, &r, write) {
                return *resp;
            }
        }
        if !fs_path_read
            && matches!(
                method,
                "PROPPATCH"
                    | "PUT"
                    | "DELETE"
                    | "MOVE"
                    | "COPY"
                    | "CHECKOUT"
                    | "CHECKIN"
                    | "UNCHECKOUT"
                    | "LABEL"
            )
        {
            if let Err(root) = self.locks.check(&call.path, false, &call.tokens) {
                return self.locked(&root);
            }
        }
        match (method, &r) {
            ("OPTIONS", _) => self.options_for(call),
            ("GET" | "HEAD", _) => self.res_get(call, &r),
            ("PROPFIND", _) => self.res_propfind(call, &r),
            ("REPORT", _) => self.res_report(call, &r),
            ("PROPPATCH", Res::Working(_) | Res::Activity(_)) => self.res_proppatch(call, &r),
            ("PROPPATCH" | "PUT" | "DELETE" | "MOVE" | "COPY" | "LOCK", Res::Version(..)) => {
                pre(405, "cannot-modify-version").header(
                    "allow",
                    "OPTIONS, GET, HEAD, PROPFIND, REPORT, LABEL, CHECKOUT",
                )
            }
            ("PUT", Res::Working(w)) => match self
                .versions
                .put_working(*w, Content::Bytes(Arc::new(call.req.body.clone())))
            {
                Ok(_) => status(204),
                Err(e) => status(io_status(&e)),
            },
            ("DELETE" | "UNCHECKOUT", Res::Working(w)) => {
                self.versions.remove_working(*w);
                status(if method == "DELETE" { 204 } else { 200 })
            }
            ("DELETE", Res::History(h)) => {
                if self.versions.remove_history(*h) {
                    status(204)
                } else {
                    pre(409, "version-history-is-in-use")
                }
            }
            ("DELETE", Res::Activity(a)) => match self.versions.remove_activity(a) {
                RemoveActivity::Removed => status(204),
                RemoveActivity::InUse => pre(409, "activity-is-in-use"),
                RemoveActivity::NotFound => status(404),
            },
            ("CHECKOUT", Res::Version(h, n)) => {
                let body = match body_xml(call) {
                    Ok(b) => b,
                    Err(r) => return *r,
                };
                let activity = match self.activity_of(call, body.as_ref()) {
                    Ok(a) => a,
                    Err(r) => return *r,
                };
                self.new_working_resource(*h, *n, activity)
            }
            ("CHECKOUT", Res::Vcc(v)) => {
                if self.versions.vcc(*v).is_some_and(|c| c.checked_out) {
                    return pre(409, "must-be-checked-in");
                }
                self.versions.set_vcc_checked_out(*v, true);
                status(200)
            }
            ("UNCHECKOUT", Res::Vcc(v)) => {
                if !self.versions.vcc(*v).is_some_and(|c| c.checked_out) {
                    return pre(409, "must-be-checked-out");
                }
                self.versions.set_vcc_checked_out(*v, false);
                status(200)
            }
            ("CHECKIN", Res::Vcc(v)) => {
                if !self.versions.vcc(*v).is_some_and(|c| c.checked_out) {
                    return pre(409, "must-be-checked-out");
                }
                match self.versions.add_baseline(*v) {
                    Ok(n) => status(201).header("location", self.res_href(&Res::Baseline(*v, n))),
                    Err(e) => status(io_status(&e)),
                }
            }
            ("CHECKIN", Res::Working(w)) => self.checkin_working(call, *w),
            ("LABEL", Res::Version(h, n)) => self.label_version(call, *h, *n),
            ("MKACTIVITY", _) => status(405),
            _ => status(405).header("allow", "OPTIONS, GET, HEAD, PROPFIND, REPORT"),
        }
    }

    fn new_working_resource(&self, h: u64, n: u32, activity: Option<String>) -> Response {
        let coll = self.versions.history(h).is_some_and(|x| x.collection);
        let content = if coll {
            None
        } else {
            match self.versions.read(Key::Version(h, n)) {
                Ok(c) => Some(c),
                Err(e) => return status(io_status(&e)),
            }
        };
        match self.versions.new_working(h, n, content, activity) {
            Ok(w) => status(201).header("location", self.res_href(&Res::Working(w))),
            Err(WorkingError::NotFound) => status(404),
            Err(WorkingError::MustBeActivity) => pre(409, "must-be-activity"),
            Err(WorkingError::Io(e)) => status(io_status(&e)),
        }
    }

    fn checkin_working(&self, call: &Call<'_>, w: u64) -> Response {
        let Some(wk) = self.versions.working(w) else {
            return status(404);
        };
        let content = self.versions.read(Key::Working(w)).ok();
        let key = DavPath::parse(&format!("/.webdav/working/{w}"), "")
            .unwrap_or_else(|_| DavPath::root());
        let comment = self.take_comment(&key);
        match self.versions.add(
            wk.history,
            NewVersion {
                content,
                preds: vec![wk.base],
                creator: call.user.clone(),
                comment,
                activity: wk.activity.clone(),
                ..NewVersion::default()
            },
        ) {
            Ok(n) => {
                self.versions.remove_working_keep_history(w);
                self.props.remove_tree(&key);
                status(201).header("location", self.version_url(wk.history, n))
            }
            Err(e) => status(io_status(&e)),
        }
    }

    /// The `DAV:comment` dead property of `key`, removed.
    fn take_comment(&self, key: &DavPath) -> Option<String> {
        let name = Name::new(DAV, "comment");
        let c = self
            .props
            .get(key)
            .into_iter()
            .find(|e| e.name == name)
            .map(|e| e.text_deep());
        if c.is_some() {
            let _ = self.props.patch(key, vec![Patch::Remove(name)]);
        }
        c
    }

    fn mkactivity(&self, call: &Call<'_>) -> Response {
        let Some(MetaPath::Activity(name)) = parse_meta(&call.path) else {
            return status(403);
        };
        if let Err(r) = self.need_meta(call, true) {
            return *r;
        }
        if let Err(root) = self
            .locks
            .check(&call.path, false, &call.tokens)
            .and_then(|()| self.locks.check_member(&call.path, &call.tokens))
        {
            return self.locked(&root);
        }
        if !call.req.body.is_empty() {
            return status(415);
        }
        match self.versions.add_activity(name, call.user.clone()) {
            ActivityCreate::Created => status(201),
            ActivityCreate::Exists => status(405),
            ActivityCreate::StorageFull => status(507),
        }
    }

    fn res_proppatch(&self, call: &Call<'_>, r: &Res) -> Response {
        let Some(key) = self.res_dead_key(r) else {
            return status(405);
        };
        let Ok(root) = xml::parse(&call.req.body) else {
            return status(400);
        };
        if !root.is(DAV, "propertyupdate") {
            return status(400);
        }
        let mut ops = Vec::new();
        let mut names = Vec::new();
        for op in root.elements() {
            let set = op.is(DAV, "set");
            if !set && !op.is(DAV, "remove") {
                continue;
            }
            for prop in op.elements().filter(|e| e.is(DAV, "prop")) {
                for p in prop.elements() {
                    names.push(p.name.clone());
                    ops.push(if set {
                        Patch::Set(p.clone())
                    } else {
                        Patch::Remove(p.name.clone())
                    });
                }
            }
        }
        if ops.len() > MAX_PROPPATCH_OPS {
            return status(400);
        }
        let protected: Vec<&Name> = names
            .iter()
            .filter(|n| {
                n.ns == DAV
                    && n.local != "comment"
                    && n.local != "displayname"
                    && crate::dav::all_live_names().contains(&n.local.as_str())
            })
            .collect();
        let fails = !protected.is_empty();
        if !fails && self.props.patch(&key, ops).is_err() {
            return status(507);
        }
        let mut s = xml_head();
        let _ = write!(
            s,
            "<D:multistatus xmlns:D=\"DAV:\"><D:response><D:href>{}</D:href>",
            escape(&self.res_href(r))
        );
        for n in &names {
            let code = if protected.contains(&n) {
                403
            } else if fails {
                424
            } else {
                200
            };
            let mut props = String::new();
            if n.ns == DAV {
                let _ = write!(props, "<D:{}/>", n.local);
            } else {
                xml::write_element(&mut props, &Element::new(n.clone()), "");
            }
            let _ = write!(
                s,
                "<D:propstat><D:prop>{props}</D:prop><D:status>{}</D:status></D:propstat>",
                status_line(code)
            );
        }
        s.push_str("</D:response></D:multistatus>");
        xml_response(207, s)
    }

    pub(crate) fn res_get(&self, call: &Call<'_>, r: &Res) -> Response {
        let listing = |title: &str, kids: Vec<Res>| {
            let mut s = format!(
                "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>{0}</title></head><body><h1>{0}</h1><ul>",
                escape(title)
            );
            for k in kids {
                let h = self.res_href(&k);
                let _ = write!(s, "<li><a href=\"{0}\">{0}</a></li>", escape(&h));
            }
            s.push_str("</ul></body></html>\n");
            Response::with_body(200, "text/html; charset=utf-8", s.into_bytes())
        };
        let version_content = |h: u64, n: u32| {
            let coll = self.versions.history(h).is_some_and(|x| x.collection);
            if coll {
                let members = self
                    .versions
                    .history(h)
                    .and_then(|x| x.get(n).and_then(|v| v.members.clone()))
                    .unwrap_or_default();
                let mut s = String::from("<!DOCTYPE html>\n<html><body><ul>");
                for (name, mh) in members {
                    let _ = write!(
                        s,
                        "<li>{} <a href=\"{1}\">{1}</a></li>",
                        escape(&name),
                        escape(&self.res_href(&Res::History(mh)))
                    );
                }
                s.push_str("</ul></body></html>\n");
                return Response::with_body(200, "text/html; charset=utf-8", s.into_bytes());
            }
            let content = match self.versions.read(Key::Version(h, n)) {
                Ok(c) => c,
                Err(e) => return status(io_status(&e)),
            };
            let ct = match &call.version {
                Some(_) => self.content_type(&call.path),
                None => "application/octet-stream".to_owned(),
            };
            let mut resp = self.send_content(call.req, content, &ct, &format!("\"v{h:x}-{n}\""));
            if let Some(v) = self.versions.history(h).and_then(|x| x.get(n).cloned()) {
                if let Some(s) = crate::dav::unix_secs(v.created) {
                    resp.headers
                        .set("last-modified", akio_http::message::format_http_date(s));
                }
            }
            resp
        };
        match r {
            Res::Version(h, n) => version_content(*h, *n),
            Res::Working(w) => match self.versions.read(Key::Working(*w)) {
                Ok(c) => self.send_content(
                    call.req,
                    c,
                    "application/octet-stream",
                    &format!("\"w{w:x}\""),
                ),
                Err(_) => {
                    let mut resp = Response::with_body(200, "application/octet-stream", Vec::new());
                    crate::dav::safe_download_headers(&mut resp);
                    resp
                }
            },
            Res::Tree(v, n, rel) => match self.tree_entry(*v, *n, rel) {
                Some((h, x)) if !self.versions.history(h).is_some_and(|y| y.collection) => {
                    version_content(h, x)
                }
                _ => listing(rel.as_str(), self.res_children(call, r)),
            },
            Res::MetaRoot | Res::Histories | Res::Activities | Res::Principals => {
                listing(&self.res_href(r), self.res_children(call, r))
            }
            Res::Principal(n) => {
                let d = match self.principal_value(n, "displayname") {
                    Live::Value(v) => v,
                    _ => escape(n).into_owned(),
                };
                Response::with_body(
                    200,
                    "text/html; charset=utf-8",
                    format!("<!DOCTYPE html>\n<html><body><h1>{d}</h1></body></html>\n")
                        .into_bytes(),
                )
            }
            Res::Fs(..) => status(405),
            _ => status(405).header("allow", "OPTIONS, PROPFIND, REPORT"),
        }
    }

    pub(crate) fn res_propfind(&self, call: &Call<'_>, r: &Res) -> Response {
        let Some(find) = Self::parse_find(&call.req.body) else {
            return status(400);
        };
        let depth = match call.req.headers.get("depth").map(str::trim) {
            Some("0") => Depth::Zero,
            Some("1") => Depth::One,
            None => Depth::Infinity,
            Some(d) if d.eq_ignore_ascii_case("infinity") => Depth::Infinity,
            Some(_) => return status(400),
        };
        if matches!(&depth, Depth::Infinity) && !self.infinite_depth {
            return dav_error(403, "<D:propfind-finite-depth/>");
        }
        let max = match depth {
            Depth::Zero => 0,
            Depth::One => 1,
            Depth::Infinity => usize::MAX,
        };
        let now = Instant::now();
        let mut todo = vec![(r.clone(), 0usize)];
        let cap = self.max_responses.saturating_add(1);
        let mut found = Vec::new();
        while found.len() < cap {
            let Some((x, d)) = todo.pop() else { break };
            if d < max {
                let mut kids = self.res_children(call, &x);
                kids.reverse();
                todo.extend(kids.into_iter().map(|k| (k, d + 1)));
            }
            found.push(x);
        }
        let cut = found.len() > self.max_responses;
        if cut {
            found.truncate(self.max_responses);
        }
        let mut s = xml_head();
        s.push_str("<D:multistatus xmlns:D=\"DAV:\">");
        for x in &found {
            self.write_res(&mut s, call, x, &find, now);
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

    /// `OPTIONS`, with RFC 3253's `DAV:options` body answered.
    pub(crate) fn options_for(&self, call: &Call<'_>) -> Response {
        let Ok(Some(body)) = body_xml(call) else {
            return options();
        };
        if !body.is(DAV, "options") {
            return options();
        }
        let mut s = xml_head();
        s.push_str("<D:options-response xmlns:D=\"DAV:\">");
        let href = |h: String| format!("<D:href>{}</D:href>", escape(&h));
        for e in body.elements() {
            match (e.name.ns == DAV).then_some(e.name.local.as_str()) {
                Some("version-history-collection-set") => {
                    let _ = write!(
                        s,
                        "<D:version-history-collection-set>{}</D:version-history-collection-set>",
                        href(self.res_href(&Res::Histories))
                    );
                }
                Some("workspace-collection-set") => {
                    let _ = write!(
                        s,
                        "<D:workspace-collection-set>{}</D:workspace-collection-set>",
                        href(self.href(&DavPath::root(), true))
                    );
                }
                Some("activity-collection-set") => {
                    let _ = write!(
                        s,
                        "<D:activity-collection-set>{}</D:activity-collection-set>",
                        href(self.res_href(&Res::Activities))
                    );
                }
                _ => {}
            }
        }
        s.push_str("</D:options-response>");
        let mut r = xml_response(200, s);
        for (k, v) in options().headers.iter() {
            r.headers.set(k, v);
        }
        r
    }

    // --- Reports -----------------------------------------------------------------------------

    pub(crate) fn report(&self, call: &Call<'_>) -> Response {
        let Some(r) = self.res_at(&call.path, None) else {
            return status(404);
        };
        if let Err(resp) = self.need(call, &call.path, Privilege::Read) {
            return *resp;
        }
        self.res_report(call, &r)
    }

    pub(crate) fn res_report(&self, call: &Call<'_>, r: &Res) -> Response {
        let Ok(body) = xml::parse(&call.req.body) else {
            return status(400);
        };
        if body.name.ns != DAV {
            return pre(403, "supported-report");
        }
        let prop_find = |b: &Element| match b.child(DAV, "prop") {
            Some(p) => Find::Prop(p.elements().map(|e| e.name.clone()).collect()),
            None => Find::AllProp,
        };
        let now = Instant::now();
        match body.name.local.as_str() {
            "version-tree" => {
                let h = match r {
                    Res::Fs(p, _) => match self.versions.vcr(p) {
                        Some(v) => v.history,
                        None => return pre(403, "supported-report"),
                    },
                    Res::Version(h, _) | Res::History(h) => *h,
                    _ => return pre(403, "supported-report"),
                };
                let Some(hist) = self.versions.history(h) else {
                    return status(404);
                };
                let find = prop_find(&body);
                let mut s = xml_head();
                s.push_str("<D:multistatus xmlns:D=\"DAV:\">");
                let limit = self.max_responses;
                let cut = hist.versions.len() > limit;
                for v in hist.versions.iter().take(limit) {
                    self.write_res(&mut s, call, &Res::Version(h, v.n), &find, now);
                }
                if cut {
                    let _ = write!(
                        s,
                        "<D:response><D:href>{}</D:href><D:status>{}</D:status></D:response>",
                        escape(&self.res_href(r)),
                        status_line(507)
                    );
                }
                s.push_str("</D:multistatus>");
                xml_response(207, s)
            }
            "expand-property" => {
                let mut s = xml_head();
                s.push_str("<D:multistatus xmlns:D=\"DAV:\">");
                let mut left = 1024usize;
                let mut active = Vec::new();
                let Some(expanded) = self.expand(call, r, &body, 0, &mut left, &mut active) else {
                    return status(507);
                };
                s.push_str(&expanded);
                s.push_str("</D:multistatus>");
                xml_response(207, s)
            }
            "locate-by-history" => {
                let Res::Fs(path, meta) = r else {
                    return pre(403, "supported-report");
                };
                if !meta.is_dir {
                    return pre(403, "supported-report");
                }
                let Some(set) = body.child(DAV, "version-history-set") else {
                    return status(400);
                };
                let wanted: Vec<u64> = hrefs_in(set)
                    .iter()
                    .filter_map(|h| match self.res_of_href(call.req, h) {
                        Some(Res::History(id)) => Some(id),
                        _ => None,
                    })
                    .collect();
                let deep = call
                    .req
                    .headers
                    .get("depth")
                    .is_some_and(|d| d.trim().eq_ignore_ascii_case("infinity"));
                let mut found = vec![(path.clone(), meta.clone())];
                self.walk(call, path, if deep { usize::MAX } else { 1 }, &mut found);
                let find = prop_find(&body);
                let mut s = xml_head();
                s.push_str("<D:multistatus xmlns:D=\"DAV:\">");
                for (p, m) in found.into_iter().skip(1) {
                    if !self.can_read(call, &p) {
                        continue;
                    }
                    if self
                        .versions
                        .vcr(&p)
                        .is_some_and(|v| wanted.contains(&v.history))
                    {
                        self.write_res(&mut s, call, &Res::Fs(p, m), &find, now);
                    }
                }
                s.push_str("</D:multistatus>");
                xml_response(207, s)
            }
            "compare-baseline" => {
                let Res::Baseline(v, n) = r else {
                    return pre(403, "supported-report");
                };
                let Some(other) = hrefs_in(&body).into_iter().next() else {
                    return status(400);
                };
                let Some(Res::Baseline(v2, n2)) = self.res_of_href(call.req, &other) else {
                    return pre(409, "must-be-baseline");
                };
                let get = |v: u64, n: u32| {
                    self.versions
                        .vcc(v)
                        .and_then(|c| c.get(n).cloned())
                        .map(|b| b.entries)
                        .unwrap_or_default()
                };
                let (a, b) = (get(*v, *n), get(v2, n2));
                let href = |h: u64, x: u32| {
                    format!("<D:href>{}</D:href>", escape(&self.version_url(h, x)))
                };
                let mut s = xml_head();
                s.push_str("<D:compare-baseline-report xmlns:D=\"DAV:\">");
                for (_, h, x) in &b {
                    match a.iter().find(|(_, ah, _)| ah == h) {
                        None => {
                            let _ =
                                write!(s, "<D:added-version>{}</D:added-version>", href(*h, *x));
                        }
                        Some((_, _, ax)) if ax != x => {
                            let _ = write!(
                                s,
                                "<D:changed-version>{}{}</D:changed-version>",
                                href(*h, *ax),
                                href(*h, *x)
                            );
                        }
                        Some(_) => {}
                    }
                }
                for (_, h, x) in &a {
                    if !b.iter().any(|(_, bh, _)| bh == h) {
                        let _ =
                            write!(s, "<D:deleted-version>{}</D:deleted-version>", href(*h, *x));
                    }
                }
                s.push_str("</D:compare-baseline-report>");
                xml_response(200, s)
            }
            "acl-principal-prop-set" => self.acl_principal_prop_set(call, r, &body),
            "principal-match" => self.principal_match(call, r, &body),
            "principal-property-search" => self.principal_property_search(call, r, &body),
            "principal-search-property-set" => Self::principal_search_property_set(),
            _ => pre(403, "supported-report"),
        }
    }

    // --- Methods on file-system resources ----------------------------------------------------

    pub(crate) fn version_control(&self, call: &Call<'_>) -> Response {
        let path = &call.path;
        let body = match body_xml(call) {
            Ok(b) => b,
            Err(r) => return *r,
        };
        let from = body
            .as_ref()
            .filter(|b| b.is(DAV, "version-control"))
            .and_then(|b| b.child(DAV, "version"))
            .and_then(|v| hrefs_in(v).into_iter().next());
        let existing = match self.meta(path) {
            Ok(m) => m,
            Err(c) => return status(c),
        };
        if let Some(href) = from {
            // A new version-controlled resource for an existing version (in a workspace).
            if existing.is_some() {
                return pre(409, "cannot-add-to-existing-history");
            }
            let Some(Res::Version(h, n)) = self.res_of_href(call.req, &href) else {
                return pre(409, "must-be-version");
            };
            if let Err(r) = self.need_meta_target(call, &Res::Version(h, n), false) {
                return *r;
            }
            if let Err(c) = self.parent_ok(path) {
                return status(c);
            }
            if let Err(r) = self.need_parent(call, path, Privilege::Bind) {
                return *r;
            }
            let ws = self.versions.workspace_of(path);
            let clash = self
                .versions
                .model()
                .vcrs
                .iter()
                .any(|(p, v)| v.history == h && self.versions.workspace_of(p) == ws);
            if clash {
                return pre(
                    409,
                    "one-version-controlled-resource-per-history-per-workspace",
                );
            }
            return match self.materialize_inner(call, path, h, n, true) {
                Ok(()) => status(201),
                Err(r) => r,
            };
        }
        let Some(meta) = existing else {
            return status(404);
        };
        if let Err(r) = self.need(call, path, Privilege::WriteContent) {
            return *r;
        }
        if let Err(root) = self.locks.check(path, false, &call.tokens) {
            return self.locked(&root);
        }
        if self.versions.vcr(path).is_some() {
            return status(200);
        }
        let res = if meta.is_dir {
            let members = self.members_of(path);
            self.versions
                .start(path, None, Some(members), call.user.as_deref())
        } else {
            match self.fs.read(path) {
                Ok(c) => self
                    .versions
                    .start(path, Some(c), None, call.user.as_deref()),
                Err(e) => Err(e),
            }
        };
        match res {
            Ok(_) => status(200),
            Err(e) => status(io_status(&e)),
        }
    }

    pub(crate) fn checkout(&self, call: &Call<'_>) -> Response {
        let (v, hist) = match self.vcr_checks(call, false) {
            Ok(x) => x,
            Err(r) => return *r,
        };
        let body = match body_xml(call) {
            Ok(b) => b,
            Err(r) => return *r,
        };
        let activity = match self.activity_of(call, body.as_ref()) {
            Ok(a) => a,
            Err(r) => return *r,
        };
        let apply = body
            .as_ref()
            .is_some_and(|b| b.child(DAV, "apply-to-version").is_some());
        if apply || call.label.is_some() {
            let n = match &call.label {
                Some(l) => match hist.by_label(l) {
                    Some(n) => n,
                    None => return pre(409, "must-select-version-in-history"),
                },
                None => v.checked_in,
            };
            return self.new_working_resource(v.history, n, activity);
        }
        match self.versions.checkout_vcr(&call.path, activity) {
            Ok(()) => status(200),
            Err(CheckoutError::NotFound) => pre(409, "must-be-version-controlled-resource"),
            Err(CheckoutError::AlreadyCheckedOut) => pre(409, "must-be-checked-in"),
            Err(CheckoutError::MustBeActivity) => pre(409, "must-be-activity"),
        }
    }

    pub(crate) fn checkin(&self, call: &Call<'_>) -> Response {
        let path = &call.path;
        let (v, hist) = match self.vcr_checks(call, false) {
            Ok(x) => x,
            Err(r) => return *r,
        };
        let Some(base) = v.checked_out else {
            return pre(409, "must-be-checked-out");
        };
        let body = match body_xml(call) {
            Ok(b) => b,
            Err(r) => return *r,
        };
        let keep = body
            .as_ref()
            .is_some_and(|b| b.child(DAV, "keep-checked-out").is_some());
        let (content, members) = if hist.collection {
            (None, Some(self.members_of(path)))
        } else {
            match self.fs.read(path) {
                Ok(c) => (Some(c), None),
                Err(e) => return status(io_status(&e)),
            }
        };
        let mut preds = vec![base];
        for m in &v.merge_set {
            if !preds.contains(m) {
                preds.push(*m);
            }
        }
        let comment = self.take_comment(path);
        match self.versions.add(
            v.history,
            NewVersion {
                content,
                members,
                preds,
                creator: call.user.clone(),
                comment,
                activity: v.activity.clone(),
            },
        ) {
            Ok(n) => {
                self.versions.update_vcr(path, |x| {
                    x.checked_in = n;
                    x.checked_out = keep.then_some(n);
                    x.merge_set.clear();
                    if !keep {
                        x.activity = None;
                    }
                });
                status(201).header("location", self.version_url(v.history, n))
            }
            Err(e) => status(io_status(&e)),
        }
    }

    pub(crate) fn uncheckout(&self, call: &Call<'_>) -> Response {
        let (v, hist) = match self.vcr_checks(call, false) {
            Ok(x) => x,
            Err(r) => return *r,
        };
        let Some(base) = v.checked_out else {
            return pre(409, "must-be-checked-out");
        };
        if hist.collection {
            if let Err(r) = self.need(call, &call.path, Privilege::Unbind) {
                return *r;
            }
            if let Err(r) = self.need(call, &call.path, Privilege::Bind) {
                return *r;
            }
            if let Err(root) = self.locks.check(&call.path, true, &call.tokens) {
                return self.locked(&root);
            }
            let mut updated = Vec::new();
            if let Err(r) = self.select_version(call, &call.path, v.history, base, &mut updated) {
                return r;
            }
        } else if let Err(e) = self.write_version_to(&call.path, v.history, base) {
            return status(io_status(&e));
        }
        self.versions.update_vcr(&call.path, |x| {
            x.checked_out = None;
            x.merge_set.clear();
            x.activity = None;
        });
        status(200)
    }

    pub(crate) fn update(&self, call: &Call<'_>) -> Response {
        let path = &call.path;
        let meta = match self.meta(path) {
            Ok(Some(m)) => m,
            Ok(None) => return status(404),
            Err(c) => return status(c),
        };
        if let Err(r) = self.need(call, path, Privilege::WriteContent) {
            return *r;
        }
        if let Err(root) = self.locks.check(path, meta.is_dir, &call.tokens) {
            return self.locked(&root);
        }
        let body = match body_xml(call) {
            Ok(Some(b)) if b.is(DAV, "update") => b,
            Ok(_) => return status(400),
            Err(r) => return *r,
        };
        let href = body
            .child(DAV, "version")
            .and_then(|v| hrefs_in(v).into_iter().next());
        let label = body
            .child(DAV, "label-name")
            .map(|l| l.text_deep())
            .or_else(|| call.label.clone());
        let mut updated = Vec::new();
        if let Some(Res::Baseline(id, n)) =
            href.as_deref().and_then(|h| self.res_of_href(call.req, h))
        {
            // A configuration's root updated to one of its baselines.
            let Some(vcc) = self.versions.vcc(id) else {
                return status(404);
            };
            if vcc.root != *path {
                return pre(409, "must-select-baseline-of-configuration");
            }
            let Some(b) = vcc.get(n) else {
                return status(404);
            };
            if let Err(r) = self.need_meta_target(call, &Res::Baseline(id, n), false) {
                return *r;
            }
            for (rel, h, x) in b.entries.clone() {
                let target = DavPath::root()
                    .rebase(&rel, path)
                    .unwrap_or_else(|| path.clone());
                if let Err(r) = self.need_version_read(call, h, x, &target) {
                    return *r;
                }
                let mut tmp = Vec::new();
                let res = if self.versions.vcr(&target).is_some_and(|v| v.history == h) {
                    self.select_version(call, &target, h, x, &mut tmp)
                } else {
                    self.materialize(call, &target, h, x)
                };
                if let Err(r) = res {
                    return r;
                }
                updated.push(self.href(&target, self.fs.metadata(&target).is_ok_and(|m| m.is_dir)));
            }
            return multistatus_ok(&updated);
        }
        let Some((v, hist)) = self.versions.of(path) else {
            return pre(409, "must-be-version-controlled-resource");
        };
        if v.checked_out.is_some() {
            return pre(409, "must-be-checked-in");
        }
        let n = match (href, label) {
            (Some(h), _) => match self.res_of_href(call.req, &h) {
                Some(Res::Version(hh, n)) if hh == v.history => n,
                _ => return pre(409, "must-select-version-in-history"),
            },
            (None, Some(l)) => match hist.by_label(&l) {
                Some(n) => n,
                None => return pre(409, "must-select-version-in-history"),
            },
            (None, None) => return status(400),
        };
        match self.select_version(call, path, v.history, n, &mut updated) {
            Ok(()) => multistatus_ok(&updated),
            Err(r) => r,
        }
    }

    fn label_version(&self, call: &Call<'_>, h: u64, n: u32) -> Response {
        let body = match body_xml(call) {
            Ok(Some(b)) if b.is(DAV, "label") => b,
            Ok(_) => return status(400),
            Err(r) => return *r,
        };
        for op in body.elements() {
            let kind = match op.name.local.as_str() {
                "add" if op.name.ns == DAV => LabelOp::Add,
                "set" if op.name.ns == DAV => LabelOp::Set,
                "remove" if op.name.ns == DAV => LabelOp::Remove,
                _ => continue,
            };
            let Some(name) = op.child(DAV, "label-name").map(|l| l.text_deep()) else {
                return status(400);
            };
            match self.versions.label(h, n, kind, name.trim()) {
                Ok(()) => {}
                Err(LabelError::Precondition(p)) => return pre(409, p),
                Err(LabelError::StorageFull) => return status(507),
            }
        }
        status(200)
    }

    pub(crate) fn label(&self, call: &Call<'_>) -> Response {
        let (v, hist) = match self.vcr_checks(call, false) {
            Ok(x) => x,
            Err(r) => return *r,
        };
        let n = match &call.label {
            Some(l) => match hist.by_label(l) {
                Some(n) => n,
                None => return pre(409, "must-select-version-in-history"),
            },
            None => v.checked_in,
        };
        self.label_version(call, v.history, n)
    }

    pub(crate) fn merge(&self, call: &Call<'_>) -> Response {
        let path = &call.path;
        let meta = match self.meta(path) {
            Ok(Some(m)) => m,
            Ok(None) => return status(404),
            Err(c) => return status(c),
        };
        if let Err(r) = self.need(call, path, Privilege::WriteContent) {
            return *r;
        }
        if let Err(root) = self.locks.check(path, meta.is_dir, &call.tokens) {
            return self.locked(&root);
        }
        let body = match body_xml(call) {
            Ok(Some(b)) if b.is(DAV, "merge") => b,
            Ok(_) => return status(400),
            Err(r) => return *r,
        };
        let no_checkout = body.child(DAV, "no-checkout").is_some();
        let Some(src) = body.child(DAV, "source") else {
            return status(400);
        };
        // The versions to merge in, by history.
        let model = self.versions.model();
        let mut sources: Vec<(u64, u32)> = Vec::new();
        for href in hrefs_in(src) {
            match self.res_of_href(call.req, &href) {
                Some(Res::Version(h, n)) => sources.push((h, n)),
                Some(Res::Activity(a)) => {
                    for h in model.histories.values() {
                        if let Some(v) = h
                            .versions
                            .iter()
                            .filter(|v| v.activity.as_deref() == Some(a.as_str()))
                            .max_by_key(|v| v.n)
                        {
                            sources.push((h.id, v.n));
                        }
                    }
                }
                Some(Res::Baseline(id, n)) => {
                    if let Some(b) = model.vccs.get(&id).and_then(|c| c.get(n)) {
                        sources.extend(b.entries.iter().map(|(_, h, x)| (*h, *x)));
                    }
                }
                _ => return pre(409, "must-be-version-or-activity-or-baseline"),
            }
        }
        let targets: Vec<(DavPath, Vcr)> = model
            .vcrs
            .iter()
            .filter(|(p, _)| path.contains(p))
            .map(|(p, v)| (p.clone(), v.clone()))
            .collect();
        let mut merged = Vec::new();
        for (h, n) in sources {
            let Some(hist) = model.histories.get(&h) else {
                continue;
            };
            for (tp, tv) in targets.iter().filter(|(_, v)| v.history == h) {
                let cur = tv.checked_in;
                if cur == n || hist.is_ancestor(n, cur) {
                    continue;
                }
                let dir = self.fs.metadata(tp).is_ok_and(|m| m.is_dir);
                if hist.is_ancestor(cur, n) && tv.checked_out.is_none() {
                    // A descendant of what is there: take it.
                    let mut tmp = Vec::new();
                    if let Err(r) = self.select_version(call, tp, h, n, &mut tmp) {
                        return r;
                    }
                } else {
                    // Diverged: checked out with the version to merge in its merge set.
                    if let Err(r) = self.need_target_write(call, tp, dir) {
                        return r;
                    }
                    if tv.checked_out.is_none() && no_checkout {
                        return pre(409, "checkout-not-allowed");
                    }
                    self.versions.update_vcr(tp, |x| {
                        if x.checked_out.is_none() {
                            x.checked_out = Some(x.checked_in);
                        }
                        if !x.merge_set.contains(&n) {
                            x.merge_set.push(n);
                        }
                    });
                }
                merged.push(self.href(tp, dir));
            }
        }
        multistatus_ok(&merged)
    }

    pub(crate) fn mkworkspace(&self, call: &Call<'_>) -> Response {
        let path = &call.path;
        if !call.req.body.iter().all(u8::is_ascii_whitespace) {
            return status(415);
        }
        match self.meta(path) {
            Ok(Some(_)) => return status(405),
            Ok(None) => {}
            Err(c) => return status(c),
        }
        if let Err(c) = self.parent_ok(path) {
            return status(c);
        }
        if let Err(r) = self.need_parent(call, path, Privilege::Bind) {
            return *r;
        }
        if let Err(root) = self.locks.check_member(path, &call.tokens) {
            return self.locked(&root);
        }
        match self.fs.create_dir(path) {
            Ok(()) => {
                self.versions.with(|m| m.workspaces.insert(path.clone()));
                self.set_owner(call, path);
                status(201)
            }
            Err(e) => status(io_status(&e)),
        }
    }

    pub(crate) fn baseline_control(&self, call: &Call<'_>) -> Response {
        let path = &call.path;
        let meta = match self.meta(path) {
            Ok(Some(m)) => m,
            Ok(None) => return status(404),
            Err(c) => return status(c),
        };
        if !meta.is_dir {
            return pre(409, "must-be-collection");
        }
        if let Err(r) = self.need(call, path, Privilege::WriteContent) {
            return *r;
        }
        if let Err(root) = self.locks.check(path, true, &call.tokens) {
            return self.locked(&root);
        }
        if self.versions.vcc_of_root(path).is_some() {
            return pre(409, "must-not-be-baseline-controlled");
        }
        let body = match body_xml(call) {
            Ok(b) => b,
            Err(r) => return *r,
        };
        if let Some(href) = body
            .as_ref()
            .and_then(|b| b.child(DAV, "baseline"))
            .and_then(|b| hrefs_in(b).into_iter().next())
        {
            // Populate the collection from a baseline first.
            let Some(Res::Baseline(id, n)) = self.res_of_href(call.req, &href) else {
                return pre(409, "must-be-baseline");
            };
            if let Err(r) = self.need_meta_target(call, &Res::Baseline(id, n), false) {
                return *r;
            }
            let entries = self
                .versions
                .vcc(id)
                .and_then(|c| c.get(n).cloned())
                .map(|b| b.entries)
                .unwrap_or_default();
            for (rel, h, x) in entries {
                let target = DavPath::root()
                    .rebase(&rel, path)
                    .unwrap_or_else(|| path.clone());
                if let Err(r) = self.materialize(call, &target, h, x) {
                    return r;
                }
            }
        }
        match self.versions.new_vcc(path) {
            Ok(id) => status(200).header("location", self.res_href(&Res::Vcc(id))),
            Err(e) => status(io_status(&e)),
        }
    }
}
