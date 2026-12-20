//! Access control (RFC 3744): who may do what to a resource.
//!
//! Each resource may carry an access control list of [`Ace`]s; a resource without one takes
//! its ancestors' (inherited), and the root without one takes the server's default (which
//! grants everything to everyone unless configured). An ACE names a [`Principal`], grants or
//! denies [`Privilege`]s, and the first ACE that matches the requester and covers the privilege
//! decides; when none does, the privilege is denied.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use crate::path::DavPath;
use crate::xml::{DAV, Element};

/// Who an [`Ace`] applies to.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Principal {
    /// Everyone (`DAV:all`).
    All,
    /// Any authenticated user (`DAV:authenticated`).
    Authenticated,
    /// Requests without credentials (`DAV:unauthenticated`).
    Unauthenticated,
    /// One user, by the name the authenticator gives (`DAV:href` to its principal URL).
    User(String),
    /// The members of a group of the [`Directory`] (`DAV:href` to its principal URL), and of
    /// the groups in it.
    Group(String),
    /// The user who made the resource (`DAV:property` `DAV:owner`).
    Owner,
}

/// What an [`Ace`] grants or denies (RFC 3744 section 3). Aggregates cover their members:
/// `All` everything, `Write` the four write privileges, `ReadAcl` the reading of the current
/// user's privilege set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Privilege {
    /// `DAV:all`.
    All,
    /// `DAV:read`: GET, HEAD, PROPFIND, SEARCH, REPORT, and the source of a COPY.
    Read,
    /// `DAV:write`: the four below.
    Write,
    /// `DAV:write-properties`: PROPPATCH.
    WriteProperties,
    /// `DAV:write-content`: PUT on an existing file, LOCK, and versioning.
    WriteContent,
    /// `DAV:bind`: adding a member to a collection (PUT, MKCOL, COPY, MOVE into it).
    Bind,
    /// `DAV:unbind`: removing a member (DELETE, MOVE out of it).
    Unbind,
    /// `DAV:unlock`.
    Unlock,
    /// `DAV:read-acl`: reading `DAV:acl`.
    ReadAcl,
    /// `DAV:read-current-user-privilege-set`.
    ReadCurrentUserPrivilegeSet,
    /// `DAV:write-acl`: the ACL method.
    WriteAcl,
}

const ALL_PRIVILEGES: [Privilege; 11] = [
    Privilege::All,
    Privilege::Read,
    Privilege::Write,
    Privilege::WriteProperties,
    Privilege::WriteContent,
    Privilege::Bind,
    Privilege::Unbind,
    Privilege::Unlock,
    Privilege::ReadAcl,
    Privilege::ReadCurrentUserPrivilegeSet,
    Privilege::WriteAcl,
];

impl Privilege {
    /// The local name in `DAV:`.
    pub fn name(self) -> &'static str {
        match self {
            Privilege::All => "all",
            Privilege::Read => "read",
            Privilege::Write => "write",
            Privilege::WriteProperties => "write-properties",
            Privilege::WriteContent => "write-content",
            Privilege::Bind => "bind",
            Privilege::Unbind => "unbind",
            Privilege::Unlock => "unlock",
            Privilege::ReadAcl => "read-acl",
            Privilege::ReadCurrentUserPrivilegeSet => "read-current-user-privilege-set",
            Privilege::WriteAcl => "write-acl",
        }
    }

    /// The privilege named `local` in `DAV:`.
    pub fn from_name(local: &str) -> Option<Privilege> {
        ALL_PRIVILEGES.into_iter().find(|p| p.name() == local)
    }

    /// Whether granting `self` grants `other`.
    pub fn covers(self, other: Privilege) -> bool {
        self == other
            || self == Privilege::All
            || (self == Privilege::Write
                && matches!(
                    other,
                    Privilege::WriteProperties
                        | Privilege::WriteContent
                        | Privilege::Bind
                        | Privilege::Unbind
                ))
            || (self == Privilege::ReadAcl && other == Privilege::ReadCurrentUserPrivilegeSet)
    }
}

/// One access control entry.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ace {
    /// Who it applies to.
    pub principal: Principal,
    /// Grants (`true`) or denies.
    pub grant: bool,
    /// The privileges it grants or denies.
    pub privileges: Vec<Privilege>,
    /// A protected ACE cannot be changed or removed by the ACL method.
    pub protected: bool,
}

impl Ace {
    /// Grants `privileges` to `principal`.
    pub fn grant(principal: Principal, privileges: &[Privilege]) -> Ace {
        Ace {
            principal,
            grant: true,
            privileges: privileges.to_vec(),
            protected: false,
        }
    }

    /// Denies `privileges` to `principal`.
    pub fn deny(principal: Principal, privileges: &[Privilege]) -> Ace {
        Ace {
            grant: false,
            ..Ace::grant(principal, privileges)
        }
    }

    /// The same ACE, protected.
    #[must_use]
    pub fn protected(mut self) -> Ace {
        self.protected = true;
        self
    }

    fn matches(&self, user: Option<&str>, owner: Option<&str>, groups: &[String]) -> bool {
        match &self.principal {
            Principal::Group(g) => groups.contains(g),
            Principal::All => true,
            Principal::Authenticated => user.is_some(),
            Principal::Unauthenticated => user.is_none(),
            Principal::User(u) => user == Some(u.as_str()),
            Principal::Owner => user.is_some() && user == owner,
        }
    }
}

/// The users and groups the server knows: served as principal resources (RFC 3744 section
/// 2), and the groups [`Principal::Group`] ACEs name. Users and groups share one namespace.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Directory {
    users: BTreeMap<String, Option<String>>,
    groups: BTreeMap<String, (Option<String>, Vec<String>)>,
}

impl Directory {
    /// An empty directory.
    pub fn new() -> Directory {
        Directory::default()
    }

    /// Adds user `name`, shown as `display` (`DAV:displayname`) when given.
    #[must_use]
    pub fn user(mut self, name: &str, display: Option<&str>) -> Directory {
        self.users
            .insert(name.to_owned(), display.map(str::to_owned));
        self
    }

    /// Adds group `name` with `members` (users or other groups).
    #[must_use]
    pub fn group(mut self, name: &str, display: Option<&str>, members: &[&str]) -> Directory {
        self.groups.insert(
            name.to_owned(),
            (
                display.map(str::to_owned),
                members.iter().map(|m| (*m).to_owned()).collect(),
            ),
        );
        self
    }

    pub(crate) fn is_group(&self, name: &str) -> bool {
        self.groups.contains_key(name)
    }

    pub(crate) fn knows(&self, name: &str) -> bool {
        self.users.contains_key(name) || self.groups.contains_key(name)
    }

    /// Every principal's name, users then groups.
    pub(crate) fn names(&self) -> Vec<String> {
        self.users
            .keys()
            .chain(self.groups.keys())
            .cloned()
            .collect()
    }

    pub(crate) fn display(&self, name: &str) -> Option<String> {
        self.users
            .get(name)
            .cloned()
            .flatten()
            .or_else(|| self.groups.get(name).and_then(|g| g.0.clone()))
    }

    /// The direct members of group `name`.
    pub(crate) fn members(&self, name: &str) -> Vec<String> {
        self.groups
            .get(name)
            .map(|g| g.1.clone())
            .unwrap_or_default()
    }

    /// The groups `name` is directly in.
    pub(crate) fn parents(&self, name: &str) -> Vec<String> {
        self.groups
            .iter()
            .filter(|(_, g)| g.1.iter().any(|m| m == name))
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// The groups `name` is in, directly or through other groups.
    pub(crate) fn groups_of(&self, name: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut todo = vec![name.to_owned()];
        while let Some(n) = todo.pop() {
            for g in self.parents(&n) {
                if !out.contains(&g) {
                    out.push(g.clone());
                    todo.push(g);
                }
            }
        }
        out
    }
}

/// Every ACL set, and every owner, by path.
pub(crate) type AclSnapshot = (Vec<(DavPath, Vec<Ace>)>, Vec<(DavPath, String)>);

/// The ACLs set on resources and who owns each.
#[derive(Debug)]
pub(crate) struct AclStore {
    /// What is set, shared with the servers given this one's state.
    pub(crate) entries: std::sync::Arc<AclEntries>,
    pub(crate) default: Vec<Ace>,
    pub(crate) directory: Directory,
}

/// The ACLs and owners set.
#[derive(Debug, Default)]
pub(crate) struct AclEntries {
    acls: Mutex<BTreeMap<DavPath, Vec<Ace>>>,
    owners: Mutex<BTreeMap<DavPath, String>>,
}

impl Default for AclStore {
    fn default() -> AclStore {
        AclStore {
            entries: std::sync::Arc::default(),
            default: vec![Ace::grant(Principal::All, &[Privilege::All])],
            directory: Directory::default(),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The paths of `m` at or below `path`.
fn under<V>(m: &BTreeMap<DavPath, V>, path: &DavPath) -> Vec<DavPath> {
    m.range(path.clone()..)
        .map(|(k, _)| k)
        .filter(|k| path.contains(k))
        .cloned()
        .collect()
}

impl AclStore {
    /// The ACL set on `path` itself.
    pub(crate) fn own(&self, path: &DavPath) -> Option<Vec<Ace>> {
        lock(&self.entries.acls).get(path).cloned()
    }

    pub(crate) fn set(&self, path: &DavPath, aces: Vec<Ace>) {
        lock(&self.entries.acls).insert(path.clone(), aces);
    }

    /// The ACEs that apply to `path`, each with the path it is set on (an ancestor, itself,
    /// or `None` for the server's default), from the root down to the resource.
    pub(crate) fn effective(&self, path: &DavPath) -> Vec<(Ace, Option<DavPath>)> {
        let acls = lock(&self.entries.acls);
        let mut chain = Vec::new();
        let mut at = Some(path.clone());
        while let Some(p) = at {
            at = p.parent();
            chain.push(p);
        }
        chain.reverse();
        let mut out = Vec::new();
        for p in chain {
            if let Some(aces) = acls.get(&p) {
                out.extend(aces.iter().map(|a| (a.clone(), Some(p.clone()))));
            }
        }
        if !acls.contains_key(&DavPath::root()) {
            out.extend(self.default.iter().map(|a| (a.clone(), None)));
        }
        out
    }

    /// Whether `user` (`None`: unauthenticated) holds `privilege` on `path`.
    pub(crate) fn allows(&self, path: &DavPath, user: Option<&str>, privilege: Privilege) -> bool {
        let owner = self.owner(path);
        let groups = user
            .map(|u| self.directory.groups_of(u))
            .unwrap_or_default();
        let mut granted = false;
        for (ace, _) in self.effective(path) {
            if ace.matches(user, owner.as_deref(), &groups)
                && ace.privileges.iter().any(|p| p.covers(privilege))
            {
                if !ace.grant {
                    return false;
                }
                granted = true;
            }
        }
        granted
    }

    /// The privileges `user` holds on `path`.
    pub(crate) fn privileges(&self, path: &DavPath, user: Option<&str>) -> Vec<Privilege> {
        ALL_PRIVILEGES
            .into_iter()
            .filter(|p| self.allows(path, user, *p))
            .collect()
    }

    /// Whether every ACL is the default, which grants everything to everyone: no checks are
    /// needed then.
    pub(crate) fn open(&self) -> bool {
        lock(&self.entries.acls).is_empty()
            && matches!(self.default.as_slice(), [a] if a.grant
                && a.principal == Principal::All
                && a.privileges.contains(&Privilege::All))
    }

    pub(crate) fn owner(&self, path: &DavPath) -> Option<String> {
        lock(&self.entries.owners).get(path).cloned()
    }

    pub(crate) fn set_owner(&self, path: &DavPath, user: &str) {
        lock(&self.entries.owners).insert(path.clone(), user.to_owned());
    }

    pub(crate) fn remove_tree(&self, path: &DavPath) {
        for m in [&self.entries.acls] {
            let mut m = lock(m);
            for k in under(&m, path) {
                m.remove(&k);
            }
        }
        let mut o = lock(&self.entries.owners);
        for k in under(&o, path) {
            o.remove(&k);
        }
    }

    pub(crate) fn move_tree(&self, from: &DavPath, to: &DavPath) {
        {
            let mut m = lock(&self.entries.acls);
            for k in under(&m, from) {
                if let (Some(v), Some(nk)) = (m.remove(&k), from.rebase(&k, to)) {
                    m.insert(nk, v);
                }
            }
        }
        let mut o = lock(&self.entries.owners);
        for k in under(&o, from) {
            if let (Some(v), Some(nk)) = (o.remove(&k), from.rebase(&k, to)) {
                o.insert(nk, v);
            }
        }
    }

    pub(crate) fn snapshot(&self) -> AclSnapshot {
        let a = lock(&self.entries.acls)
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let o = lock(&self.entries.owners)
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        (a, o)
    }
}

/// The principal named in an ACE's `DAV:principal` element, given how user hrefs look.
pub(crate) fn parse_principal(
    el: &Element,
    principals: &str,
    dir: &Directory,
) -> Option<Principal> {
    let inner = el.elements().next()?;
    if inner.name.ns != DAV {
        return None;
    }
    match inner.name.local.as_str() {
        "all" => Some(Principal::All),
        "authenticated" => Some(Principal::Authenticated),
        "unauthenticated" => Some(Principal::Unauthenticated),
        "property" => inner.child(DAV, "owner").map(|_| Principal::Owner),
        "href" => {
            let href = inner.text_deep();
            let (_, path) = crate::path::uri_path(href.trim())?;
            let name = path.strip_prefix(principals)?.trim_end_matches('/');
            let name = DavPath::parse(&format!("/{name}"), "").ok()?;
            let seg: Vec<&str> = name.segments().collect();
            if seg.len() != 1 {
                return None;
            }
            let n = seg[0].to_owned();
            Some(if dir.is_group(&n) {
                Principal::Group(n)
            } else {
                Principal::User(n)
            })
        }
        _ => None,
    }
}

/// `DAV:principal`'s content for `p`.
pub(crate) fn principal_xml(p: &Principal, principals: &str) -> String {
    match p {
        Principal::All => "<D:all/>".to_owned(),
        Principal::Authenticated => "<D:authenticated/>".to_owned(),
        Principal::Unauthenticated => "<D:unauthenticated/>".to_owned(),
        Principal::Owner => "<D:property><D:owner/></D:property>".to_owned(),
        Principal::User(u) | Principal::Group(u) => format!(
            "<D:href>{}</D:href>",
            crate::xml::escape(&user_href(principals, u))
        ),
    }
}

/// The principal URL of user `u`.
pub(crate) fn user_href(principals: &str, u: &str) -> String {
    let p = DavPath::root()
        .join(u)
        .map_or_else(String::new, |p| p.href("", false));
    format!("{}{}", principals.trim_end_matches('/'), p)
}

/// `DAV:supported-privilege-set`'s content.
pub(crate) fn supported_privilege_set() -> String {
    fn leaf(p: Privilege, abs: bool) -> String {
        format!(
            "<D:supported-privilege><D:privilege><D:{}/></D:privilege>{}<D:description xml:lang=\"en\">{}</D:description></D:supported-privilege>",
            p.name(),
            if abs { "<D:abstract/>" } else { "" },
            p.name()
        )
    }
    let mut s = String::from(
        "<D:supported-privilege><D:privilege><D:all/></D:privilege><D:description xml:lang=\"en\">all</D:description>",
    );
    s.push_str(&leaf(Privilege::Read, false));
    s.push_str(
        "<D:supported-privilege><D:privilege><D:write/></D:privilege><D:description xml:lang=\"en\">write</D:description>",
    );
    for p in [
        Privilege::WriteProperties,
        Privilege::WriteContent,
        Privilege::Bind,
        Privilege::Unbind,
    ] {
        s.push_str(&leaf(p, false));
    }
    s.push_str("</D:supported-privilege>");
    s.push_str(&leaf(Privilege::Unlock, false));
    s.push_str(
        "<D:supported-privilege><D:privilege><D:read-acl/></D:privilege><D:description xml:lang=\"en\">read-acl</D:description>",
    );
    s.push_str(&leaf(Privilege::ReadCurrentUserPrivilegeSet, false));
    s.push_str("</D:supported-privilege>");
    s.push_str(&leaf(Privilege::WriteAcl, false));
    s.push_str("</D:supported-privilege>");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> DavPath {
        DavPath::parse(s, "").unwrap()
    }

    #[test]
    fn default_grants_everything() {
        let s = AclStore::default();
        assert!(s.open());
        assert!(s.allows(&p("/x"), None, Privilege::WriteAcl));
    }

    #[test]
    fn inheritance_order_and_aggregates() {
        let s = AclStore::default();
        s.set(
            &p("/"),
            vec![
                Ace::grant(Principal::Authenticated, &[Privilege::Read]),
                Ace::grant(Principal::User("admin".into()), &[Privilege::All]),
            ],
        );
        s.set(
            &p("/home/ann"),
            vec![
                Ace::deny(Principal::User("bob".into()), &[Privilege::Read]),
                Ace::grant(Principal::Owner, &[Privilege::Write]),
            ],
        );
        s.set_owner(&p("/home/ann/f"), "ann");
        assert!(!s.open());
        assert!(!s.allows(&p("/x"), None, Privilege::Read));
        assert!(s.allows(&p("/x"), Some("bob"), Privilege::Read));
        assert!(!s.allows(&p("/x"), Some("bob"), Privilege::WriteContent));
        assert!(s.allows(&p("/x"), Some("admin"), Privilege::WriteAcl));
        // Denied below, before the inherited grant.
        assert!(!s.allows(&p("/home/ann/f"), Some("bob"), Privilege::Read));
        // The owner may write (write covers write-content) and read (inherited).
        assert!(s.allows(&p("/home/ann/f"), Some("ann"), Privilege::WriteContent));
        assert!(s.allows(&p("/home/ann/f"), Some("ann"), Privilege::Read));
        assert!(!s.allows(&p("/home/ann/g"), Some("ann"), Privilege::WriteContent));
        assert_eq!(s.privileges(&p("/x"), Some("bob")), vec![Privilege::Read]);
        assert_eq!(s.effective(&p("/home/ann/f")).len(), 4);
    }

    #[test]
    fn ancestor_deny_beats_descendant_grant() {
        let s = AclStore::default();
        s.set(
            &p("/"),
            vec![Ace::deny(Principal::User("bob".into()), &[Privilege::All])],
        );
        s.set(
            &p("/pub/work"),
            vec![Ace::grant(Principal::User("bob".into()), &[Privilege::All])],
        );
        assert!(!s.allows(&p("/pub/work"), Some("bob"), Privilege::Read));
        assert!(!s.allows(&p("/pub/work"), Some("bob"), Privilege::WriteContent));
        let eff = s.effective(&p("/pub/work"));
        assert_eq!(
            eff.iter()
                .find(|(a, _)| a.principal == Principal::User("bob".into()))
                .map(|x| x.1.clone()),
            Some(Some(p("/")))
        );
    }

    #[test]
    fn groups() {
        let s = AclStore {
            directory: Directory::new()
                .user("ann", Some("Ann"))
                .group("dev", None, &["ann"])
                .group("staff", None, &["dev", "bob"]),
            ..AclStore::default()
        };
        assert_eq!(
            s.directory.groups_of("ann"),
            vec!["dev".to_owned(), "staff".to_owned()]
        );
        s.set(
            &p("/"),
            vec![Ace::grant(
                Principal::Group("staff".into()),
                &[Privilege::Read],
            )],
        );
        assert!(s.allows(&p("/x"), Some("ann"), Privilege::Read));
        assert!(s.allows(&p("/x"), Some("bob"), Privilege::Read));
        assert!(!s.allows(&p("/x"), Some("eve"), Privilege::Read));
        assert_eq!(s.directory.display("ann").as_deref(), Some("Ann"));
        assert_eq!(
            s.directory.members("staff"),
            vec!["dev".to_owned(), "bob".to_owned()]
        );
    }

    #[test]
    fn tree_moves() {
        let s = AclStore::default();
        s.set(
            &p("/a/b"),
            vec![Ace::grant(Principal::All, &[Privilege::Read])],
        );
        s.set_owner(&p("/a/b"), "u");
        s.move_tree(&p("/a"), &p("/z"));
        assert!(s.own(&p("/a/b")).is_none());
        assert!(s.own(&p("/z/b")).is_some());
        assert_eq!(s.owner(&p("/z/b")).as_deref(), Some("u"));
        s.remove_tree(&p("/z"));
        assert!(s.own(&p("/z/b")).is_none() && s.owner(&p("/z/b")).is_none());
    }

    #[test]
    fn principals() {
        let parse = |x: &str| {
            let el = crate::xml::parse(
                format!("<D:principal xmlns:D=\"DAV:\">{x}</D:principal>").as_bytes(),
            )
            .unwrap();
            parse_principal(
                &el,
                "/principals/",
                &Directory::new().group("staff", None, &["ann"]),
            )
        };
        assert_eq!(parse("<D:all/>"), Some(Principal::All));
        assert_eq!(
            parse("<D:property><D:owner/></D:property>"),
            Some(Principal::Owner)
        );
        assert_eq!(
            parse("<D:href>http://h/principals/ann%20b/</D:href>"),
            Some(Principal::User("ann b".into()))
        );
        assert_eq!(parse("<D:href>/elsewhere/ann</D:href>"), None);
        assert_eq!(
            parse("<D:href>/principals/staff</D:href>"),
            Some(Principal::Group("staff".into()))
        );
        assert_eq!(parse("<D:self/>"), None);
        assert_eq!(user_href("/principals/", "ann b"), "/principals/ann%20b");
        assert!(Privilege::Write.covers(Privilege::Bind));
        assert!(!Privilege::Write.covers(Privilege::WriteAcl));
        assert_eq!(Privilege::from_name("read-acl"), Some(Privilege::ReadAcl));
    }
}
