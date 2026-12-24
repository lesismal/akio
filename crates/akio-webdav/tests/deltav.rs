//! ADR-214 over real HTTP/1.1 connections: RFC 3253 beyond its core (version histories,
//! expand-property, labels, UPDATE, working resources, MERGE, workspaces, activities,
//! baselines, version-controlled collections), principal resources with groups and RFC 3744's
//! reports, and SEARCH's query schema.
#![allow(missing_docs)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use akio::{Config, Engine, Listener};
use akio_http::serve;
use akio_webdav::{Ace, Directory, LocalFs, MemFs, Principal, Privilege, WebDav};

struct Server {
    engine: Engine,
}

impl Server {
    fn start(dav: WebDav) -> Server {
        let engine = Engine::builder()
            .config({
                let mut v = Config::default();
                v.shutdown_timeout = Duration::from_millis(500);
                v
            })
            .listen(
                Listener::tcp("127.0.0.1:0".parse().unwrap())
                    .threads(2)
                    .serve(serve(dav)),
            )
            .build()
            .unwrap();
        engine.start().unwrap();
        Server { engine }
    }

    fn addr(&self) -> SocketAddr {
        self.engine.local_addrs()[0]
    }

    fn req(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Resp {
        let mut s = TcpStream::connect(self.addr()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut h = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\n",
            self.addr(),
            body.len()
        );
        for (k, v) in headers {
            h.push_str(&format!("{k}: {v}\r\n"));
        }
        h.push_str("\r\n");
        s.write_all(h.as_bytes()).unwrap();
        s.write_all(body.as_bytes()).unwrap();
        let mut all = Vec::new();
        s.read_to_end(&mut all).unwrap();
        let end = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8(all[..end].to_vec()).unwrap();
        let mut lines = head.split("\r\n");
        let status = lines
            .next()
            .unwrap()
            .split(' ')
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let h = lines
            .map(|l| {
                let (k, v) = l.split_once(':').unwrap();
                (k.to_ascii_lowercase(), v.trim().to_owned())
            })
            .collect();
        Resp {
            status,
            h,
            body: String::from_utf8_lossy(&all[end + 4..]).into_owned(),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.engine.shutdown();
        self.engine.wait();
    }
}

#[derive(Debug)]
struct Resp {
    status: u16,
    h: HashMap<String, String>,
    body: String,
}

impl Resp {
    fn header(&self, n: &str) -> Option<&str> {
        self.h.get(n).map(String::as_str)
    }
}

fn props(names: &str) -> String {
    format!(r#"<D:propfind xmlns:D="DAV:"><D:prop>{names}</D:prop></D:propfind>"#)
}

fn hrefs(t: &str) -> Vec<String> {
    t.split("<D:href>")
        .skip(1)
        .map(|x| x.split("</D:href>").next().unwrap().to_owned())
        .collect()
}

const VTREE: &str = r#"<D:version-tree xmlns:D="DAV:"><D:prop><D:version-name/><D:predecessor-set/><D:label-name-set/><D:activity-set/></D:prop></D:version-tree>"#;

fn label(op: &str, name: &str) -> String {
    format!(
        r#"<D:label xmlns:D="DAV:"><D:{op}><D:label-name>{name}</D:label-name></D:{op}></D:label>"#
    )
}

fn update_to(href: &str) -> String {
    format!(r#"<D:update xmlns:D="DAV:"><D:version><D:href>{href}</D:href></D:version></D:update>"#)
}

fn mem() -> Server {
    Server::start(WebDav::new(MemFs::new()))
}

#[test]
fn version_histories_and_expand_property() {
    let s = mem();
    s.req("PUT", "/f", &[], "one");
    s.req("VERSION-CONTROL", "/f", &[], "");
    s.req("PUT", "/f", &[], "two");
    let t = s
        .req(
            "PROPFIND",
            "/f",
            &[("Depth", "0")],
            &props("<D:version-history/><D:checked-in/>"),
        )
        .body;
    assert!(
        t.contains("<D:version-history><D:href>/.webdav/history/1</D:href>"),
        "{t}"
    );
    let t = s
        .req(
            "PROPFIND",
            "/.webdav/history/1",
            &[("Depth", "0")],
            &props("<D:resourcetype/><D:version-set/><D:root-version/>"),
        )
        .body;
    assert!(t.contains("<D:version-history/>"), "{t}");
    assert!(t.contains("<D:version-set><D:href>/.webdav/history/1/1</D:href><D:href>/.webdav/history/1/2</D:href>"), "{t}");
    assert!(
        t.contains("<D:root-version><D:href>/.webdav/history/1/1</D:href>"),
        "{t}"
    );
    // The histories collection lists it.
    let t = s
        .req(
            "PROPFIND",
            "/.webdav/history/",
            &[("Depth", "1")],
            &props("<D:resourcetype/>"),
        )
        .body;
    assert!(hrefs(&t).contains(&"/.webdav/history/1".to_owned()), "{t}");
    // A version reads back by its own URL.
    assert_eq!(s.req("GET", "/.webdav/history/1/1", &[], "").body, "one");
    // expand-property: the checked-in version's name, through the href.
    let ex = r#"<D:expand-property xmlns:D="DAV:"><D:property name="checked-in"><D:property name="version-name"/><D:property name="version-history"><D:property name="root-version"/></D:property></D:property></D:expand-property>"#;
    let t = s.req("REPORT", "/f", &[], ex).body;
    assert!(
        t.contains("<D:checked-in><D:response><D:href>/.webdav/history/1/2</D:href>"),
        "{t}"
    );
    assert!(t.contains("<D:version-name>2</D:version-name>"), "{t}");
    assert!(
        t.contains("<D:root-version><D:href>/.webdav/history/1/1</D:href></D:root-version>"),
        "{t}"
    );
    // locate-by-history finds the VCR of a history.
    s.req("MKCOL", "/d", &[], "");
    let dest = s.url("/d/g");
    s.req("COPY", "/f", &[("Destination", &dest)], "");
    s.req("VERSION-CONTROL", "/d/g", &[], "");
    let lbh = r#"<D:locate-by-history xmlns:D="DAV:"><D:version-history-set><D:href>/.webdav/history/2</D:href></D:version-history-set><D:prop><D:version-history/></D:prop></D:locate-by-history>"#;
    let t = s.req("REPORT", "/d", &[], lbh).body;
    assert_eq!(hrefs(&t), ["/d/g", "/.webdav/history/2"], "{t}");
    // A history in use cannot be deleted; once its last VCR is gone it is dropped with it.
    assert_eq!(s.req("DELETE", "/.webdav/history/1", &[], "").status, 409);
    s.req("DELETE", "/f", &[], "");
    assert_eq!(s.req("DELETE", "/.webdav/history/1", &[], "").status, 404);
    assert_eq!(s.req("GET", "/.webdav/history/1/1", &[], "").status, 404);
}

#[test]
fn labels_and_update() {
    let s = mem();
    s.req("PUT", "/f", &[], "one");
    s.req("VERSION-CONTROL", "/f", &[], "");
    s.req("PUT", "/f", &[], "two");
    s.req("PUT", "/f", &[], "three");
    // Label the checked-in version, then version 1 by its URL.
    assert_eq!(
        s.req("LABEL", "/f", &[], &label("add", "latest")).status,
        200
    );
    assert_eq!(
        s.req("LABEL", "/.webdav/history/1/1", &[], &label("add", "first"))
            .status,
        200
    );
    let r = s.req("LABEL", "/.webdav/history/1/2", &[], &label("add", "first"));
    assert_eq!(r.status, 409);
    assert!(r.body.contains("must-be-new-label"));
    // A Label header reads the labelled version.
    assert_eq!(s.req("GET", "/f", &[("Label", "first")], "").body, "one");
    assert_eq!(s.req("GET", "/f", &[("Label", "nope")], "").status, 409);
    let t = s
        .req(
            "PROPFIND",
            "/.webdav/history/1/1",
            &[("Depth", "0")],
            &props("<D:label-name-set/>"),
        )
        .body;
    assert!(t.contains("<D:label-name>first</D:label-name>"), "{t}");
    // UPDATE back to version 1 by label, then forward by href.
    let r = s.req(
        "UPDATE",
        "/f",
        &[],
        r#"<D:update xmlns:D="DAV:"><D:label-name>first</D:label-name></D:update>"#,
    );
    assert_eq!(r.status, 207);
    assert_eq!(s.req("GET", "/f", &[], "").body, "one");
    let t = s
        .req(
            "PROPFIND",
            "/f",
            &[("Depth", "0")],
            &props("<D:checked-in/>"),
        )
        .body;
    assert!(t.contains("/.webdav/history/1/1"), "{t}");
    assert_eq!(
        s.req("UPDATE", "/f", &[], &update_to("/.webdav/history/1/3"))
            .status,
        207
    );
    assert_eq!(s.req("GET", "/f", &[], "").body, "three");
    // Set moves a label; remove takes it off.
    assert_eq!(
        s.req(
            "LABEL",
            "/.webdav/history/1/2",
            &[],
            &label("set", "latest")
        )
        .status,
        200
    );
    assert_eq!(s.req("GET", "/f", &[("Label", "latest")], "").body, "two");
    assert_eq!(
        s.req(
            "LABEL",
            "/.webdav/history/1/2",
            &[],
            &label("remove", "latest")
        )
        .status,
        200
    );
    assert_eq!(
        s.req(
            "LABEL",
            "/.webdav/history/1/2",
            &[],
            &label("remove", "latest")
        )
        .status,
        409
    );
    // UPDATE needs a checked-in VCR, and a version of its own history.
    s.req("CHECKOUT", "/f", &[], "");
    assert!(
        s.req("UPDATE", "/f", &[], &update_to("/.webdav/history/1/1"))
            .body
            .contains("must-be-checked-in")
    );
    s.req("UNCHECKOUT", "/f", &[], "");
    s.req("PUT", "/g", &[], "g");
    s.req("VERSION-CONTROL", "/g", &[], "");
    let r = s.req("UPDATE", "/g", &[], &update_to("/.webdav/history/1/1"));
    assert!(
        r.body.contains("must-select-version-in-history"),
        "{}",
        r.body
    );
}

#[test]
fn working_resources_and_merge() {
    let s = mem();
    s.req("PUT", "/f", &[], "base");
    s.req("VERSION-CONTROL", "/f", &[], "");
    s.req("PUT", "/f", &[], "main-2");
    // A working resource from version 1: a branch.
    let r = s.req("CHECKOUT", "/.webdav/history/1/1", &[], "");
    assert_eq!(r.status, 201);
    let w = r.header("location").unwrap().to_owned();
    assert!(w.starts_with("/.webdav/working/"), "{w}");
    assert_eq!(s.req("GET", &w, &[], "").body, "base");
    assert_eq!(s.req("PUT", &w, &[], "branch-3").status, 204);
    let t = s
        .req(
            "PROPFIND",
            &w,
            &[("Depth", "0")],
            &props("<D:checked-out/>"),
        )
        .body;
    assert!(t.contains("/.webdav/history/1/1"), "{t}");
    let r = s.req("CHECKIN", &w, &[], "");
    assert_eq!(r.status, 201);
    assert_eq!(r.header("location"), Some("/.webdav/history/1/3"));
    assert_eq!(s.req("GET", &w, &[], "").status, 404);
    // The VCR is at 2; version 3 diverged from 1: MERGE checks the VCR out with 3 to merge.
    let merge = |src: &str, extra: &str| {
        format!(
            r#"<D:merge xmlns:D="DAV:"><D:source><D:href>{src}</D:href></D:source>{extra}</D:merge>"#
        )
    };
    let r = s.req(
        "MERGE",
        "/f",
        &[],
        &merge("/.webdav/history/1/3", "<D:no-checkout/>"),
    );
    assert!(r.body.contains("checkout-not-allowed"), "{}", r.body);
    let r = s.req("MERGE", "/f", &[], &merge("/.webdav/history/1/3", ""));
    assert_eq!(r.status, 207);
    assert!(hrefs(&r.body).contains(&"/f".to_owned()));
    let t = s
        .req(
            "PROPFIND",
            "/f",
            &[("Depth", "0")],
            &props("<D:checked-out/><D:merge-set/>"),
        )
        .body;
    assert!(
        t.contains("<D:merge-set><D:href>/.webdav/history/1/3</D:href>"),
        "{t}"
    );
    // The client merges the content and checks in: the version has both predecessors.
    s.req("PUT", "/f", &[], "merged");
    let r = s.req("CHECKIN", "/f", &[], "");
    assert_eq!(r.header("location"), Some("/.webdav/history/1/4"));
    let t = s.req("REPORT", "/f", &[], VTREE).body;
    assert!(t.contains("<D:predecessor-set><D:href>/.webdav/history/1/2</D:href><D:href>/.webdav/history/1/3</D:href>"), "{t}");
    // A descendant merges in by updating.
    s.req("UPDATE", "/f", &[], &update_to("/.webdav/history/1/1"));
    s.req("MERGE", "/f", &[], &merge("/.webdav/history/1/4", ""));
    assert_eq!(s.req("GET", "/f", &[], "").body, "merged");
    // apply-to-version: a working resource from a VCR's checked-in version.
    let r = s.req(
        "CHECKOUT",
        "/f",
        &[],
        r#"<D:checkout xmlns:D="DAV:"><D:apply-to-version/></D:checkout>"#,
    );
    assert_eq!(r.status, 201);
    let w = r.header("location").unwrap().to_owned();
    assert_eq!(s.req("GET", &w, &[], "").body, "merged");
    assert_eq!(s.req("UNCHECKOUT", &w, &[], "").status, 200);
    // keep-checked-out stays checked out on the new version.
    s.req("CHECKOUT", "/f", &[], "");
    s.req("PUT", "/f", &[], "five");
    let r = s.req(
        "CHECKIN",
        "/f",
        &[],
        r#"<D:checkin xmlns:D="DAV:"><D:keep-checked-out/></D:checkin>"#,
    );
    assert_eq!(r.header("location"), Some("/.webdav/history/1/5"));
    let t = s
        .req(
            "PROPFIND",
            "/f",
            &[("Depth", "0")],
            &props("<D:checked-out/>"),
        )
        .body;
    assert!(t.contains("/.webdav/history/1/5"), "{t}");
}

#[test]
fn workspaces_and_activities() {
    let s = mem();
    s.req("PUT", "/f", &[], "v1");
    s.req("VERSION-CONTROL", "/f", &[], "");
    assert_eq!(s.req("MKWORKSPACE", "/ws", &[], "").status, 201);
    assert_eq!(s.req("MKWORKSPACE", "/ws", &[], "").status, 405);
    // A VCR in the workspace for an existing version shares its history.
    let vc = r#"<D:version-control xmlns:D="DAV:"><D:version><D:href>/.webdav/history/1/1</D:href></D:version></D:version-control>"#;
    assert_eq!(s.req("VERSION-CONTROL", "/ws/f", &[], vc).status, 201);
    assert_eq!(s.req("GET", "/ws/f", &[], "").body, "v1");
    let r = s.req("VERSION-CONTROL", "/ws/f2", &[], vc);
    assert!(
        r.body
            .contains("one-version-controlled-resource-per-history-per-workspace"),
        "{}",
        r.body
    );
    let t = s
        .req(
            "PROPFIND",
            "/ws/f",
            &[("Depth", "0")],
            &props("<D:workspace/><D:version-history/>"),
        )
        .body;
    assert!(t.contains("<D:workspace><D:href>/ws/</D:href>"), "{t}");
    assert!(t.contains("/.webdav/history/1<"), "{t}");
    // An activity: a checkout in it, a checkin records it.
    assert_eq!(
        s.req("MKACTIVITY", "/.webdav/activity/fix-1", &[], "")
            .status,
        201
    );
    assert_eq!(
        s.req("MKACTIVITY", "/.webdav/activity/fix-1", &[], "")
            .status,
        405
    );
    let co = r#"<D:checkout xmlns:D="DAV:"><D:activity-set><D:href>/.webdav/activity/fix-1</D:href></D:activity-set></D:checkout>"#;
    assert_eq!(s.req("CHECKOUT", "/ws/f", &[], co).status, 200);
    let t = s
        .req(
            "PROPFIND",
            "/.webdav/activity/fix-1",
            &[("Depth", "0")],
            &props("<D:resourcetype/><D:activity-checkout-set/>"),
        )
        .body;
    assert!(t.contains("<D:activity/>"), "{t}");
    assert!(
        t.contains("<D:activity-checkout-set><D:href>/ws/f</D:href>"),
        "{t}"
    );
    let t = s
        .req(
            "PROPFIND",
            "/ws/",
            &[("Depth", "0")],
            &props("<D:workspace-checkout-set/>"),
        )
        .body;
    assert!(t.contains("<D:href>/ws/f</D:href>"), "{t}");
    s.req("PUT", "/ws/f", &[], "fixed");
    let r = s.req("CHECKIN", "/ws/f", &[], "");
    let v = r.header("location").unwrap().to_owned();
    let t = s
        .req(
            "PROPFIND",
            "/.webdav/activity/fix-1",
            &[("Depth", "0")],
            &props("<D:activity-version-set/>"),
        )
        .body;
    assert!(t.contains(&format!("<D:href>{v}</D:href>")), "{t}");
    let t = s
        .req(
            "PROPFIND",
            &v,
            &[("Depth", "0")],
            &props("<D:activity-set/>"),
        )
        .body;
    assert!(t.contains("/.webdav/activity/fix-1"), "{t}");
    // The activity merges into the main line.
    let m = r#"<D:merge xmlns:D="DAV:"><D:source><D:href>/.webdav/activity/fix-1</D:href></D:source></D:merge>"#;
    assert_eq!(s.req("MERGE", "/f", &[], m).status, 207);
    assert_eq!(s.req("GET", "/f", &[], "").body, "fixed");
    // OPTIONS tells where histories, workspaces and activities go.
    let o = r#"<D:options xmlns:D="DAV:"><D:version-history-collection-set/><D:workspace-collection-set/><D:activity-collection-set/></D:options>"#;
    let r = s.req("OPTIONS", "/", &[], o);
    assert!(
        r.body
            .contains("<D:version-history-collection-set><D:href>/.webdav/history/</D:href>"),
        "{}",
        r.body
    );
    assert!(
        r.body
            .contains("<D:activity-collection-set><D:href>/.webdav/activity/</D:href>"),
        "{}",
        r.body
    );
    assert!(
        r.body
            .contains("<D:workspace-collection-set><D:href>/</D:href>"),
        "{}",
        r.body
    );
}

#[test]
fn baselines() {
    let s = mem();
    s.req("MKCOL", "/proj", &[], "");
    s.req("MKCOL", "/proj/src", &[], "");
    s.req("PUT", "/proj/a.txt", &[], "a1");
    s.req("PUT", "/proj/src/b.txt", &[], "b1");
    s.req("VERSION-CONTROL", "/proj/a.txt", &[], "");
    s.req("VERSION-CONTROL", "/proj/src/b.txt", &[], "");
    let r = s.req("BASELINE-CONTROL", "/proj", &[], "");
    assert_eq!(r.status, 200);
    let vcc = r.header("location").unwrap().to_owned();
    assert_eq!(s.req("BASELINE-CONTROL", "/proj", &[], "").status, 409);
    let t = s
        .req(
            "PROPFIND",
            "/proj",
            &[("Depth", "0")],
            &props("<D:version-controlled-configuration/>"),
        )
        .body;
    assert!(t.contains(&vcc), "{t}");
    // Change a file; a new baseline through the configuration's checkout and checkin.
    s.req("PUT", "/proj/a.txt", &[], "a2");
    assert_eq!(s.req("CHECKIN", &vcc, &[], "").status, 409);
    assert_eq!(s.req("CHECKOUT", &vcc, &[], "").status, 200);
    let r = s.req("CHECKIN", &vcc, &[], "");
    assert_eq!(r.status, 201);
    let b2 = r.header("location").unwrap().to_owned();
    let b1 = format!("{}/1", b2.rsplit_once('/').unwrap().0);
    // compare-baseline: a.txt changed.
    let cmp =
        format!(r#"<D:compare-baseline xmlns:D="DAV:"><D:href>{b2}</D:href></D:compare-baseline>"#);
    let t = s.req("REPORT", &b1, &[], &cmp).body;
    assert!(t.contains("<D:changed-version><D:href>/.webdav/history/1/1</D:href><D:href>/.webdav/history/1/2</D:href></D:changed-version>"), "{t}");
    assert!(
        !t.contains("added-version") && !t.contains("deleted-version"),
        "{t}"
    );
    // The baseline's collection: read-only, its versions.
    let t = s
        .req(
            "PROPFIND",
            &b1,
            &[("Depth", "0")],
            &props("<D:baseline-collection/>"),
        )
        .body;
    let tree = hrefs(&t)[1].clone();
    assert!(tree.ends_with("/tree/"), "{tree}");
    assert_eq!(s.req("GET", &format!("{tree}a.txt"), &[], "").body, "a1");
    assert_eq!(
        s.req("GET", &format!("{tree}src/b.txt"), &[], "").body,
        "b1"
    );
    let t = s
        .req(
            "PROPFIND",
            &tree,
            &[("Depth", "infinity")],
            &props("<D:resourcetype/>"),
        )
        .body;
    assert_eq!(hrefs(&t).len(), 4, "{t}");
    // UPDATE the root to baseline 1: a.txt goes back, a deleted file comes back.
    s.req("DELETE", "/proj/src/b.txt", &[], "");
    let r = s.req("UPDATE", "/proj", &[], &update_to(&b1));
    assert_eq!(r.status, 207, "{}", r.body);
    assert_eq!(s.req("GET", "/proj/a.txt", &[], "").body, "a1");
    assert_eq!(s.req("GET", "/proj/src/b.txt", &[], "").body, "b1");
    // A new collection populated from a baseline.
    let bc = format!(
        r#"<D:baseline-control xmlns:D="DAV:"><D:baseline><D:href>{b2}</D:href></D:baseline></D:baseline-control>"#
    );
    s.req("MKCOL", "/copy", &[], "");
    assert_eq!(s.req("BASELINE-CONTROL", "/copy", &[], &bc).status, 200);
    assert_eq!(s.req("GET", "/copy/a.txt", &[], "").body, "a2");
    assert_eq!(s.req("GET", "/copy/src/b.txt", &[], "").body, "b1");
}

#[test]
fn versioning_namespace_and_targets_check_per_resource_acl() {
    let dav = WebDav::new(MemFs::new())
        .basic_auth("test", users)
        .default_acl(vec![Ace::grant(
            Principal::Authenticated,
            &[Privilege::All],
        )]);
    let s = Server::start(dav.clone());
    let admin = basic("ann");
    let bob = basic("bob");
    let admin_hdrs = [("Authorization", admin.as_str())];
    let bob_hdrs = [("Authorization", bob.as_str())];

    assert_eq!(s.req("PUT", "/f", &admin_hdrs, "one").status, 201);
    assert_eq!(s.req("VERSION-CONTROL", "/f", &admin_hdrs, "").status, 200);
    assert_eq!(s.req("PUT", "/f", &admin_hdrs, "two").status, 204);
    let r = s.req("GET", "/f", &admin_hdrs, "");
    assert_eq!(r.status, 200);
    assert_eq!(r.body, "two");

    let acl = vec![
        Ace::grant(Principal::User("ann".into()), &[Privilege::All]).protected(),
        Ace::deny(Principal::User("bob".into()), &[Privilege::Read]),
    ];
    dav.set_acl("/f", acl).unwrap();
    assert_eq!(s.req("GET", "/f", &bob_hdrs, "").status, 403);
    assert_eq!(
        s.req("GET", "/.webdav/history/1/1", &bob_hdrs, "").status,
        403
    );
    let t = s
        .req(
            "PROPFIND",
            "/.webdav/history/",
            &[("Authorization", bob.as_str()), ("Depth", "1")],
            &props("<D:resourcetype/>"),
        )
        .body;
    assert!(!t.contains("/.webdav/history/1"), "{t}");
    let lbh = r#"<D:locate-by-history xmlns:D="DAV:"><D:version-history-set><D:href>/.webdav/history/1</D:href></D:version-history-set><D:prop><D:version-history/></D:prop></D:locate-by-history>"#;
    let t = s.req("REPORT", "/", &bob_hdrs, lbh).body;
    assert!(!t.contains("<D:href>/f</D:href>"), "{t}");

    // Bob may bind at the root, but the source version's VCR denies him read.
    let vc = r#"<D:version-control xmlns:D="DAV:"><D:version><D:href>/.webdav/history/1/1</D:href></D:version></D:version-control>"#;
    assert_eq!(s.req("VERSION-CONTROL", "/copy", &bob_hdrs, vc).status, 403);
    assert_eq!(s.req("GET", "/copy", &admin_hdrs, "").status, 404);

    // Build a baseline tree, then deny Bob both read and write on one member.
    assert_eq!(s.req("MKCOL", "/proj", &admin_hdrs, "").status, 201);
    assert_eq!(s.req("MKCOL", "/proj/src", &admin_hdrs, "").status, 201);
    assert_eq!(s.req("PUT", "/proj/a.txt", &admin_hdrs, "a1").status, 201);
    assert_eq!(
        s.req("PUT", "/proj/src/b.txt", &admin_hdrs, "b1").status,
        201
    );
    assert_eq!(
        s.req("VERSION-CONTROL", "/proj/a.txt", &admin_hdrs, "")
            .status,
        200
    );
    assert_eq!(
        s.req("VERSION-CONTROL", "/proj/src/b.txt", &admin_hdrs, "")
            .status,
        200
    );
    let r = s.req("BASELINE-CONTROL", "/proj", &admin_hdrs, "");
    assert_eq!(r.status, 200);
    let vcc = r.header("location").unwrap().to_owned();
    let id = vcc.rsplit('/').next().unwrap();
    let baseline = format!("/.webdav/baseline/{id}/1");
    assert_eq!(
        s.req("PUT", "/proj/src/b.txt", &admin_hdrs, "b2").status,
        204
    );

    dav.set_acl(
        "/proj/src/b.txt",
        vec![
            Ace::grant(Principal::User("ann".into()), &[Privilege::All]).protected(),
            Ace::deny(
                Principal::User("bob".into()),
                &[Privilege::Read, Privilege::WriteContent],
            ),
        ],
    )
    .unwrap();
    assert_eq!(
        s.req("UPDATE", "/proj", &bob_hdrs, &update_to(&baseline))
            .status,
        403
    );
    assert_eq!(s.req("GET", "/proj/src/b.txt", &admin_hdrs, "").body, "b2");
    assert_eq!(
        s.req("GET", &format!("{baseline}/tree/src/b.txt"), &bob_hdrs, "")
            .status,
        403
    );
    assert_eq!(s.req("MKCOL", "/copy2", &bob_hdrs, "").status, 201);
    let bc = format!(
        r#"<D:baseline-control xmlns:D="DAV:"><D:baseline><D:href>{baseline}</D:href></D:baseline></D:baseline-control>"#
    );
    assert_eq!(
        s.req("BASELINE-CONTROL", "/copy2", &bob_hdrs, &bc).status,
        403
    );
}

#[test]
fn expand_property_checks_read_on_targets() {
    let dav = WebDav::new(MemFs::new())
        .basic_auth("t", users)
        .default_acl(vec![Ace::grant(
            Principal::User("ann".into()),
            &[Privilege::All],
        )]);
    let s = Server::start(dav.clone());
    let admin = basic("ann");
    let bob = basic("bob");
    assert_eq!(
        s.req("PUT", "/pub", &[("Authorization", &admin)], "x")
            .status,
        201
    );
    dav.set_acl(
        "/pub",
        vec![Ace::grant(Principal::Authenticated, &[Privilege::All])],
    )
    .unwrap();
    let ex = r#"<D:expand-property xmlns:D="DAV:"><D:property name="owner"><D:property name="displayname"/></D:property></D:expand-property>"#;
    let t = s.req("REPORT", "/pub", &[("Authorization", &bob)], ex).body;
    assert!(
        t.contains("<D:response><D:href>/principals/ann</D:href><D:status>HTTP/1.1 403"),
        "{t}"
    );
}

#[test]
fn uncheckout_respects_descendant_locks() {
    let s = mem();
    assert_eq!(s.req("MKCOL", "/c", &[], "").status, 201);
    assert_eq!(s.req("PUT", "/c/a", &[], "a").status, 201);
    assert_eq!(s.req("VERSION-CONTROL", "/c/a", &[], "").status, 200);
    assert_eq!(s.req("VERSION-CONTROL", "/c", &[], "").status, 200);
    assert_eq!(s.req("CHECKOUT", "/c", &[], "").status, 200);
    assert_eq!(s.req("PUT", "/c/b", &[], "b").status, 201);
    assert_eq!(s.req("VERSION-CONTROL", "/c/b", &[], "").status, 200);
    let lockinfo = r#"<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>"#;
    let r = s.req("LOCK", "/c/b", &[("Timeout", "Second-3600")], lockinfo);
    assert_eq!(r.status, 200);
    let token = r.header("lock-token").unwrap().to_owned();
    let r = s.req("UNCHECKOUT", "/c", &[], "");
    assert_eq!(r.status, 423, "{}", r.body);
    assert_eq!(s.req("GET", "/c/b", &[], "").body, "b");
    assert_eq!(
        s.req("UNLOCK", "/c/b", &[("lock-token", &token)], "")
            .status,
        204
    );
    let r = s.req("UNCHECKOUT", "/c", &[], "");
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(s.req("GET", "/c/b", &[], "").status, 404);
}

#[test]
fn uncheckout_requires_collection_membership_privileges() {
    let dav = WebDav::new(MemFs::new())
        .basic_auth("t", users)
        .default_acl(vec![Ace::grant(
            Principal::User("ann".into()),
            &[Privilege::All],
        )]);
    let s = Server::start(dav.clone());
    let ann = basic("ann");
    let bob = basic("bob");
    assert_eq!(
        s.req("MKCOL", "/c", &[("Authorization", &ann)], "").status,
        201
    );
    assert_eq!(
        s.req("PUT", "/c/a", &[("Authorization", &ann)], "a").status,
        201
    );
    assert_eq!(
        s.req("VERSION-CONTROL", "/c/a", &[("Authorization", &ann)], "")
            .status,
        200
    );
    assert_eq!(
        s.req("VERSION-CONTROL", "/c", &[("Authorization", &ann)], "")
            .status,
        200
    );
    assert_eq!(
        s.req("CHECKOUT", "/c", &[("Authorization", &ann)], "")
            .status,
        200
    );
    dav.set_acl(
        "/c",
        vec![Ace::grant(
            Principal::User("bob".into()),
            &[Privilege::WriteContent],
        )],
    )
    .unwrap();
    let r = s.req("UNCHECKOUT", "/c", &[("Authorization", &bob)], "");
    assert_eq!(r.status, 403, "{}", r.body);
}

#[test]
fn version_controlled_collections() {
    let s = mem();
    s.req("MKCOL", "/c", &[], "");
    s.req("PUT", "/c/a", &[], "a");
    s.req("VERSION-CONTROL", "/c/a", &[], "");
    s.req("PUT", "/c/plain", &[], "p");
    assert_eq!(s.req("VERSION-CONTROL", "/c", &[], "").status, 200);
    // A new version-controlled member, checked in with the collection.
    s.req("CHECKOUT", "/c", &[], "");
    s.req("PUT", "/c/b", &[], "b");
    s.req("VERSION-CONTROL", "/c/b", &[], "");
    let r = s.req("CHECKIN", "/c", &[], "");
    let v2 = r.header("location").unwrap().to_owned();
    let t = s
        .req(
            "PROPFIND",
            &v2,
            &[("Depth", "0")],
            &props("<D:version-controlled-binding-set/>"),
        )
        .body;
    assert!(t.contains("<D:binding-name>a</D:binding-name>"), "{t}");
    assert!(t.contains("<D:binding-name>b</D:binding-name>"), "{t}");
    assert!(!t.contains("plain"), "{t}");
    // Back to version 1: b is unbound; forward to 2: b comes back. Plain members stay.
    let v1 = format!("{}/1", v2.rsplit_once('/').unwrap().0);
    let r = s.req("UPDATE", "/c", &[], &update_to(&v1));
    assert_eq!(r.status, 207, "{} {v1}", r.body);
    assert_eq!(s.req("GET", "/c/b", &[], "").status, 404);
    assert_eq!(s.req("GET", "/c/plain", &[], "").body, "p");
    assert_eq!(s.req("UPDATE", "/c", &[], &update_to(&v2)).status, 207);
    assert_eq!(s.req("GET", "/c/b", &[], "").body, "b");
}

// --- Principals ------------------------------------------------------------------------------

fn users(u: &str, p: &str) -> bool {
    p == "pw" && matches!(u, "ann" | "bob" | "eve")
}

fn basic(u: &str) -> String {
    format!(
        "Basic {}",
        akio_crypto::base64::STANDARD.encode(format!("{u}:pw"))
    )
}

#[test]
fn principals_groups_and_reports() {
    let dir = Directory::new()
        .user("ann", Some("Ann Lee"))
        .user("bob", Some("Bob Ray"))
        .user("eve", None)
        .group("dev", Some("Developers"), &["ann"])
        .group("staff", Some("All staff"), &["dev", "bob"]);
    let dav = WebDav::new(MemFs::new())
        .basic_auth("t", users)
        .directory(dir)
        .default_acl(vec![
            Ace::grant(Principal::Group("staff".into()), &[Privilege::All]),
            Ace::grant(Principal::Authenticated, &[Privilege::Read]),
        ]);
    let s = Server::start(dav.clone());
    let (ann, bob, eve) = (basic("ann"), basic("bob"), basic("eve"));
    // The principal collection and its members.
    let t = s
        .req(
            "PROPFIND",
            "/principals/",
            &[("Depth", "1"), ("Authorization", &ann)],
            &props("<D:resourcetype/><D:displayname/>"),
        )
        .body;
    for p in [
        "/principals/ann",
        "/principals/bob",
        "/principals/dev",
        "/principals/staff",
    ] {
        assert!(hrefs(&t).contains(&p.to_owned()), "{p}: {t}");
    }
    assert!(t.contains("<D:principal/>") && t.contains("Ann Lee"), "{t}");
    let t = s
        .req(
            "PROPFIND",
            "/principals/staff",
            &[("Depth", "0"), ("Authorization", &ann)],
            &props("<D:group-member-set/><D:group-membership/>"),
        )
        .body;
    assert!(
        t.contains(
            "<D:group-member-set><D:href>/principals/dev</D:href><D:href>/principals/bob</D:href>"
        ),
        "{t}"
    );
    let t = s
        .req(
            "PROPFIND",
            "/principals/ann",
            &[("Depth", "0"), ("Authorization", &ann)],
            &props("<D:group-membership/>"),
        )
        .body;
    assert!(
        t.contains("<D:group-membership><D:href>/principals/dev</D:href>"),
        "{t}"
    );
    assert_eq!(
        s.req(
            "PROPFIND",
            "/principals/nobody",
            &[("Authorization", &ann)],
            ""
        )
        .status,
        404
    );
    assert_eq!(s.req("PROPFIND", "/principals/", &[], "").status, 401);
    // Group ACEs: ann (through dev) and bob write, eve only reads.
    assert_eq!(
        s.req("PUT", "/f", &[("Authorization", &ann)], "x").status,
        201
    );
    assert_eq!(
        s.req("PUT", "/g", &[("Authorization", &bob)], "x").status,
        201
    );
    assert_eq!(
        s.req("PUT", "/h", &[("Authorization", &eve)], "x").status,
        403
    );
    assert_eq!(
        s.req("GET", "/f", &[("Authorization", &eve)], "").status,
        200
    );
    // An ACL naming a group by href.
    let acl = r#"<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>/principals/dev</D:href></D:principal><D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace></D:acl>"#;
    assert_eq!(
        s.req("ACL", "/f", &[("Authorization", &ann)], acl).status,
        200
    );
    let t = s
        .req(
            "PROPFIND",
            "/f",
            &[("Depth", "0"), ("Authorization", &ann)],
            &props("<D:acl/>"),
        )
        .body;
    assert!(
        t.contains("<D:principal><D:href>/principals/dev</D:href></D:principal>"),
        "{t}"
    );
    // principal-property-search on display names.
    let pps = r#"<D:principal-property-search xmlns:D="DAV:"><D:property-search><D:prop><D:displayname/></D:prop><D:match>ray</D:match></D:property-search><D:prop><D:displayname/></D:prop></D:principal-property-search>"#;
    let t = s
        .req("REPORT", "/principals/", &[("Authorization", &ann)], pps)
        .body;
    assert_eq!(hrefs(&t), ["/principals/bob"], "{t}");
    let r = s.req(
        "REPORT",
        "/principals/",
        &[("Authorization", &ann)],
        r#"<D:principal-search-property-set xmlns:D="DAV:"/>"#,
    );
    assert!(r.body.contains("<D:displayname/>"), "{}", r.body);
    // principal-match: self on the principals, owner on a collection.
    let pm = r#"<D:principal-match xmlns:D="DAV:"><D:self/><D:prop><D:displayname/></D:prop></D:principal-match>"#;
    let mut got = hrefs(
        &s.req("REPORT", "/principals/", &[("Authorization", &ann)], pm)
            .body,
    );
    got.sort();
    assert_eq!(
        got,
        ["/principals/ann", "/principals/dev", "/principals/staff"]
    );
    let pm = r#"<D:principal-match xmlns:D="DAV:"><D:principal-property><D:owner/></D:principal-property></D:principal-match>"#;
    let t = s.req("REPORT", "/", &[("Authorization", &bob)], pm).body;
    assert_eq!(hrefs(&t), ["/g"], "{t}");
    // The owner no longer allowed to read the resource does not get its properties.
    dav.set_acl(
        "/g",
        vec![
            Ace::grant(Principal::User("ann".into()), &[Privilege::All]),
            Ace::deny(Principal::User("bob".into()), &[Privilege::Read]),
        ],
    )
    .unwrap();
    let t = s.req("REPORT", "/", &[("Authorization", &bob)], pm).body;
    assert!(!hrefs(&t).contains(&"/g".to_owned()), "{t}");
    // acl-principal-prop-set: the principals of /f's ACL.
    let apps = r#"<D:acl-principal-prop-set xmlns:D="DAV:"><D:prop><D:displayname/></D:prop></D:acl-principal-prop-set>"#;
    let t = s.req("REPORT", "/f", &[("Authorization", &ann)], apps).body;
    let mut got = hrefs(&t);
    got.sort();
    assert_eq!(got, ["/principals/dev", "/principals/staff"], "{t}");
    assert!(t.contains("Developers"), "{t}");
}

// --- SEARCH schema ---------------------------------------------------------------------------

#[test]
fn search_query_schema() {
    let s = mem();
    let q =
        r#"<D:query-schema-discovery xmlns:D="DAV:"><D:basicsearch/></D:query-schema-discovery>"#;
    let r = s.req("SEARCH", "/", &[], q);
    assert_eq!(r.status, 207);
    assert!(r.body.contains("<D:basicsearchschema>"), "{}", r.body);
    assert!(r.body.contains("<D:propdesc><D:prop><D:getcontentlength/></D:prop><D:datatype><xs:nonNegativeInteger/></D:datatype>"), "{}", r.body);
    assert!(
        r.body.contains("<D:opdesc allow-pcdata=\"yes\"><D:like/>"),
        "{}",
        r.body
    );
    assert!(r.body.contains("<D:any-other-property>"));
    let bad = r#"<D:query-schema-discovery xmlns:D="DAV:"><D:other/></D:query-schema-discovery>"#;
    assert_eq!(s.req("SEARCH", "/", &[], bad).status, 422);
}

#[test]
fn versioning_propfind_respects_configured_limits() {
    let s = Server::start(WebDav::new(MemFs::new()).max_propfind_responses(2));
    for f in ["/a", "/b"] {
        assert_eq!(s.req("PUT", f, &[], "x").status, 201);
        assert_eq!(s.req("VERSION-CONTROL", f, &[], "").status, 200);
    }
    let r = s.req(
        "PROPFIND",
        "/.webdav/history/",
        &[("Depth", "infinity")],
        &props("<D:version-set/>"),
    );
    assert_eq!(r.status, 207);
    assert!(r.body.contains("507 Insufficient Storage"), "{}", r.body);

    let s = Server::start(WebDav::new(MemFs::new()).allow_infinite_depth(false));
    assert_eq!(
        s.req(
            "PROPFIND",
            "/.webdav/history/",
            &[("Depth", "infinity")],
            &props("<D:version-set/>"),
        )
        .status,
        403
    );
    assert_eq!(
        s.req(
            "PROPFIND",
            "/.webdav/history/",
            &[("Depth", "bogus")],
            &props("<D:version-set/>"),
        )
        .status,
        400
    );
}

#[test]
fn principal_match_answers_are_bounded() {
    let s = Server::start(WebDav::new(MemFs::new()).max_propfind_responses(1));
    assert_eq!(s.req("PUT", "/a", &[], "a").status, 201);
    assert_eq!(s.req("PUT", "/b", &[], "b").status, 201);
    let pm = r#"<D:principal-match xmlns:D="DAV:"><D:principal-property><D:owner/></D:principal-property></D:principal-match>"#;
    let r = s.req("REPORT", "/", &[], pm);
    assert_eq!(r.status, 207);
    assert!(r.body.contains("507 Insufficient Storage"), "{}", r.body);
}

#[test]
fn update_rebinds_a_vcr_from_another_history() {
    let s = mem();
    assert_eq!(s.req("PUT", "/a.txt", &[], "one").status, 201);
    assert_eq!(s.req("VERSION-CONTROL", "/a.txt", &[], "").status, 200);
    let r = s.req("BASELINE-CONTROL", "/", &[], "");
    assert_eq!(r.status, 200);
    let vcc = r.header("location").unwrap().to_owned();
    assert_eq!(s.req("CHECKOUT", &vcc, &[], "").status, 200);
    let r = s.req("CHECKIN", &vcc, &[], "");
    assert_eq!(r.status, 201);
    let baseline = r.header("location").unwrap().to_owned();
    let dest = s.url("/old.txt");
    assert_eq!(
        s.req("MOVE", "/a.txt", &[("Destination", &dest)], "")
            .status,
        201
    );
    assert_eq!(s.req("PUT", "/a.txt", &[], "two").status, 201);
    assert_eq!(s.req("VERSION-CONTROL", "/a.txt", &[], "").status, 200);
    let r = s.req("UPDATE", "/", &[], &update_to(&baseline));
    assert_eq!(r.status, 207, "{}", r.body);
    assert_eq!(s.req("GET", "/a.txt", &[], "").body, "one");
    let t = s
        .req(
            "PROPFIND",
            "/a.txt",
            &[("Depth", "0")],
            &props("<D:version-history/>"),
        )
        .body;
    assert!(
        t.contains("<D:version-history><D:href>/.webdav/history/1</D:href>"),
        "{t}"
    );
}

// --- Persistence -----------------------------------------------------------------------------

#[test]
fn versioning_state_outlives_the_server() {
    let base = std::env::temp_dir().join(format!("akio-webdav-dv-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("root");
    std::fs::create_dir_all(&root).unwrap();
    let make = || {
        WebDav::new(LocalFs::new(&root).unwrap())
            .persist(base.join("state"))
            .unwrap()
    };
    let (w, vcc);
    {
        let s = Server::start(make());
        s.req("PUT", "/f", &[], "one");
        s.req("VERSION-CONTROL", "/f", &[], "");
        s.req("PUT", "/f", &[], "two");
        s.req("LABEL", "/.webdav/history/1/1", &[], &label("add", "first"));
        s.req("MKWORKSPACE", "/ws", &[], "");
        s.req("MKACTIVITY", "/.webdav/activity/a1", &[], "");
        w = s
            .req("CHECKOUT", "/.webdav/history/1/2", &[], "")
            .header("location")
            .unwrap()
            .to_owned();
        s.req("PUT", &w, &[], "draft");
        vcc = s
            .req("BASELINE-CONTROL", "/", &[], "")
            .header("location")
            .unwrap()
            .to_owned();
    }
    let s = Server::start(make());
    assert_eq!(s.req("GET", "/f", &[("Label", "first")], "").body, "one");
    assert_eq!(s.req("GET", &w, &[], "").body, "draft");
    assert_eq!(
        s.req("PROPFIND", "/.webdav/activity/a1", &[("Depth", "0")], "")
            .status,
        207
    );
    let t = s
        .req(
            "PROPFIND",
            "/ws/",
            &[("Depth", "0")],
            &props("<D:workspace/>"),
        )
        .body;
    assert!(t.contains("<D:workspace><D:href>/ws/</D:href>"), "{t}");
    assert_eq!(s.req("PROPFIND", &vcc, &[("Depth", "0")], "").status, 207);
    // New ids do not reuse old ones.
    let w2 = s
        .req("CHECKOUT", "/.webdav/history/1/1", &[], "")
        .header("location")
        .unwrap()
        .to_owned();
    assert_ne!(w, w2);
    drop(s);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn checkout_set_hides_unreadable_vcrs() {
    let dav = WebDav::new(MemFs::new())
        .basic_auth("t", users)
        .default_acl(vec![
            Ace::grant(Principal::User("ann".into()), &[Privilege::All]),
            Ace::grant(Principal::User("bob".into()), &[Privilege::Read]),
        ]);
    let s = Server::start(dav.clone());
    let ann = basic("ann");
    let bob = basic("bob");
    assert_eq!(
        s.req("MKCOL", "/pub", &[("Authorization", &ann)], "")
            .status,
        201
    );
    assert_eq!(
        s.req("MKWORKSPACE", "/priv", &[("Authorization", &ann)], "")
            .status,
        201
    );
    assert_eq!(
        s.req("PUT", "/pub/f", &[("Authorization", &ann)], "v1")
            .status,
        201
    );
    assert_eq!(
        s.req("VERSION-CONTROL", "/pub/f", &[("Authorization", &ann)], "")
            .status,
        200
    );
    // Bind a second VCR in workspace /priv to the same history (version 1) and check it out.
    let vc_body = r#"<D:version-control xmlns:D="DAV:"><D:version><D:href>/.webdav/history/1/1</D:href></D:version></D:version-control>"#;
    assert_eq!(
        s.req(
            "VERSION-CONTROL",
            "/priv/f",
            &[("Authorization", &ann)],
            vc_body
        )
        .status,
        201
    );
    assert_eq!(
        s.req("CHECKOUT", "/priv/f", &[("Authorization", &ann)], "")
            .status,
        200
    );
    dav.set_acl(
        "/priv",
        vec![Ace::deny(Principal::User("bob".into()), &[Privilege::Read])],
    )
    .unwrap();

    let vt =
        r#"<D:version-tree xmlns:D="DAV:"><D:prop><D:checkout-set/></D:prop></D:version-tree>"#;
    let r = s.req("REPORT", "/pub/f", &[("Authorization", &bob)], vt);
    assert_eq!(r.status, 207, "{}", r.body);
    assert!(
        !r.body.contains("/priv/f"),
        "checkout-set disclosed unreadable VCR: {}",
        r.body
    );
    // ann can still see /priv/f in checkout-set.
    let r_ann = s.req("REPORT", "/pub/f", &[("Authorization", &ann)], vt);
    assert_eq!(r_ann.status, 207, "{}", r_ann.body);
    assert!(r_ann.body.contains("/priv/f"), "{}", r_ann.body);
}

#[test]
fn principal_property_search_requires_supported_report_and_root_read() {
    let dir = Directory::new()
        .user("ann", Some("Ann Lee"))
        .user("bob", Some("Bob Ray"));
    let dav = WebDav::new(MemFs::new())
        .basic_auth("t", users)
        .directory(dir)
        .default_acl(vec![
            Ace::grant(Principal::User("ann".into()), &[Privilege::All]),
            Ace::deny(Principal::User("bob".into()), &[Privilege::Read]),
        ]);
    let s = Server::start(dav.clone());
    let ann = basic("ann");
    let bob = basic("bob");
    assert_eq!(
        s.req("MKCOL", "/mine", &[("Authorization", &ann)], "")
            .status,
        201
    );
    assert_eq!(
        s.req("PUT", "/mine/f", &[("Authorization", &ann)], "ok")
            .status,
        201
    );
    dav.set_acl(
        "/mine",
        vec![Ace::grant(
            Principal::User("bob".into()),
            &[Privilege::Read],
        )],
    )
    .unwrap();
    let search = r#"<D:principal-property-search xmlns:D="DAV:">
        <D:property-search><D:prop><D:displayname/></D:prop><D:match>ann</D:match></D:property-search>
        <D:prop><D:displayname/></D:prop>
    </D:principal-property-search>"#;
    // File resource does not support principal-property-search, and bob lacks root read.
    let r = s.req("REPORT", "/mine/f", &[("Authorization", &bob)], search);
    assert_eq!(r.status, 403, "{}", r.body);
    assert!(!r.body.contains("Ann Lee"), "{}", r.body);
    // Direct REPORT on /principals/ is also denied without root read.
    let r = s.req("REPORT", "/principals/", &[("Authorization", &bob)], search);
    assert_eq!(r.status, 403, "{}", r.body);
    assert!(!r.body.contains("Ann Lee"), "{}", r.body);
}

#[test]
fn update_baseline_and_collection_require_read_on_member_histories() {
    let dav = WebDav::new(MemFs::new())
        .basic_auth("t", users)
        .default_acl(vec![
            Ace::grant(Principal::User("ann".into()), &[Privilege::All]),
            Ace::grant(
                Principal::User("bob".into()),
                &[
                    Privilege::Read,
                    Privilege::WriteContent,
                    Privilege::Bind,
                    Privilege::Unbind,
                ],
            ),
        ]);
    let s = Server::start(dav.clone());
    let ann = basic("ann");
    let bob = basic("bob");
    assert_eq!(
        s.req("MKCOL", "/c", &[("Authorization", &ann)], "").status,
        201
    );
    assert_eq!(
        s.req("PUT", "/c/secret", &[("Authorization", &ann)], "classified")
            .status,
        201
    );
    assert_eq!(
        s.req(
            "VERSION-CONTROL",
            "/c/secret",
            &[("Authorization", &ann)],
            ""
        )
        .status,
        200
    );
    assert_eq!(
        s.req("VERSION-CONTROL", "/c", &[("Authorization", &ann)], "")
            .status,
        200
    );
    let r = s.req("BASELINE-CONTROL", "/c", &[("Authorization", &ann)], "");
    assert_eq!(r.status, 200);
    let vcc = r.header("location").unwrap().to_owned();
    assert_eq!(
        s.req("CHECKOUT", &vcc, &[("Authorization", &ann)], "")
            .status,
        200
    );
    let r = s.req("CHECKIN", &vcc, &[("Authorization", &ann)], "");
    assert_eq!(r.status, 201);
    let baseline = r.header("location").unwrap().to_owned();

    // Deny bob read on /c/secret.
    dav.set_acl(
        "/c/secret",
        vec![Ace::deny(Principal::User("bob".into()), &[Privilege::Read])],
    )
    .unwrap();

    // Baseline UPDATE must refuse when bob cannot read /c/secret.
    let r = s.req(
        "UPDATE",
        "/c",
        &[("Authorization", &bob)],
        &update_to(&baseline),
    );
    assert_eq!(r.status, 403, "{}", r.body);

    // Collection UPDATE to version 1 after removing /c/secret while another VCR holds its history
    // (unreadable to bob) must also refuse.
    let vc_body = r#"<D:version-control xmlns:D="DAV:"><D:version><D:href>/.webdav/history/1/1</D:href></D:version></D:version-control>"#;
    assert_eq!(
        s.req("MKWORKSPACE", "/vault", &[("Authorization", &ann)], "")
            .status,
        201
    );
    assert_eq!(
        s.req(
            "VERSION-CONTROL",
            "/vault/s",
            &[("Authorization", &ann)],
            vc_body
        )
        .status,
        201
    );
    dav.set_acl(
        "/vault",
        vec![Ace::deny(Principal::User("bob".into()), &[Privilege::Read])],
    )
    .unwrap();
    // Create version 2 of /c without /c/secret, then let bob try to UPDATE /c back to v1.
    assert_eq!(
        s.req("CHECKOUT", "/c", &[("Authorization", &ann)], "")
            .status,
        200
    );
    assert_eq!(
        s.req("DELETE", "/c/secret", &[("Authorization", &ann)], "")
            .status,
        204
    );
    assert_eq!(
        s.req("CHECKIN", "/c", &[("Authorization", &ann)], "")
            .status,
        201
    );
    let r = s.req(
        "UPDATE",
        "/c",
        &[("Authorization", &bob)],
        &update_to("/.webdav/history/2/1"),
    );
    assert_eq!(r.status, 403, "{}", r.body);
    assert_eq!(
        s.req("GET", "/c/secret", &[("Authorization", &bob)], "")
            .status,
        404
    );
}

#[test]
fn workspace_checkout_set_omits_acl_hidden_descendants() {
    let dav = WebDav::new(MemFs::new())
        .basic_auth("t", users)
        .default_acl(vec![
            Ace::grant(Principal::User("ann".into()), &[Privilege::All]),
            Ace::grant(Principal::User("bob".into()), &[Privilege::Read]),
        ]);
    let s = Server::start(dav.clone());
    let ann = basic("ann");
    let bob = basic("bob");
    assert_eq!(
        s.req("MKWORKSPACE", "/ws", &[("Authorization", &ann)], "")
            .status,
        201
    );
    for name in ["pub", "sec"] {
        let p = format!("/ws/{name}");
        assert_eq!(
            s.req("PUT", &p, &[("Authorization", &ann)], name).status,
            201
        );
        assert_eq!(
            s.req("VERSION-CONTROL", &p, &[("Authorization", &ann)], "")
                .status,
            200
        );
        assert_eq!(
            s.req("CHECKOUT", &p, &[("Authorization", &ann)], "").status,
            200
        );
    }
    dav.set_acl(
        "/ws/sec",
        vec![Ace::deny(Principal::User("bob".into()), &[Privilege::Read])],
    )
    .unwrap();
    let prop =
        r#"<D:propfind xmlns:D="DAV:"><D:prop><D:workspace-checkout-set/></D:prop></D:propfind>"#;
    let r = s.req(
        "PROPFIND",
        "/ws",
        &[("Authorization", &bob), ("Depth", "0")],
        prop,
    );
    assert_eq!(r.status, 207, "{}", r.body);
    assert!(r.body.contains("/ws/pub"), "{}", r.body);
    assert!(!r.body.contains("/ws/sec"), "{}", r.body);
    // ann still sees both.
    let r = s.req(
        "PROPFIND",
        "/ws",
        &[("Authorization", &ann), ("Depth", "0")],
        prop,
    );
    assert_eq!(r.status, 207, "{}", r.body);
    assert!(
        r.body.contains("/ws/pub") && r.body.contains("/ws/sec"),
        "{}",
        r.body
    );
}

#[test]
fn version_controlled_binding_set_omits_acl_hidden_members() {
    let dav = WebDav::new(MemFs::new())
        .basic_auth("t", users)
        .default_acl(vec![
            Ace::grant(Principal::User("ann".into()), &[Privilege::All]),
            Ace::grant(Principal::User("bob".into()), &[Privilege::Read]),
        ]);
    let s = Server::start(dav.clone());
    let ann = basic("ann");
    let bob = basic("bob");
    assert_eq!(
        s.req("MKCOL", "/coll", &[("Authorization", &ann)], "")
            .status,
        201
    );
    for name in ["pub", "sec"] {
        let p = format!("/coll/{name}");
        assert_eq!(
            s.req("PUT", &p, &[("Authorization", &ann)], name).status,
            201
        );
        assert_eq!(
            s.req("VERSION-CONTROL", &p, &[("Authorization", &ann)], "")
                .status,
            200
        );
    }
    assert_eq!(
        s.req("VERSION-CONTROL", "/coll", &[("Authorization", &ann)], "")
            .status,
        200
    );
    dav.set_acl(
        "/coll/sec",
        vec![Ace::deny(Principal::User("bob".into()), &[Privilege::Read])],
    )
    .unwrap();
    let report = r#"<D:version-tree xmlns:D="DAV:"><D:prop><D:version-controlled-binding-set/></D:prop></D:version-tree>"#;
    let r = s.req("REPORT", "/coll", &[("Authorization", &bob)], report);
    assert_eq!(r.status, 207, "{}", r.body);
    assert!(
        r.body.contains("<D:binding-name>pub</D:binding-name>"),
        "{}",
        r.body
    );
    assert!(
        !r.body.contains("<D:binding-name>sec</D:binding-name>"),
        "{}",
        r.body
    );
    assert!(!r.body.contains("/.webdav/history/2"), "{}", r.body);
    // ann still sees both bindings.
    let r = s.req("REPORT", "/coll", &[("Authorization", &ann)], report);
    assert_eq!(r.status, 207, "{}", r.body);
    assert!(
        r.body.contains("<D:binding-name>sec</D:binding-name>"),
        "{}",
        r.body
    );
}

#[test]
fn version_tree_report_respects_max_responses() {
    let s = Server::start(WebDav::new(MemFs::new()).max_propfind_responses(3));
    assert_eq!(s.req("PUT", "/doc", &[], "v1").status, 201);
    assert_eq!(s.req("VERSION-CONTROL", "/doc", &[], "").status, 200);
    for i in 2..=5 {
        assert_eq!(s.req("PUT", "/doc", &[], &format!("v{i}")).status, 204);
    }
    let report =
        r#"<D:version-tree xmlns:D="DAV:"><D:prop><D:version-name/></D:prop></D:version-tree>"#;
    let r = s.req("REPORT", "/doc", &[], report);
    assert_eq!(r.status, 207, "{}", r.body);
    assert!(
        r.body.contains("<D:version-name>1</D:version-name>"),
        "{}",
        r.body
    );
    assert!(
        r.body.contains("<D:version-name>3</D:version-name>"),
        "{}",
        r.body
    );
    assert!(
        !r.body.contains("<D:version-name>4</D:version-name>"),
        "{}",
        r.body
    );
    assert!(r.body.contains("507 Insufficient Storage"), "{}", r.body);
}

#[test]
fn concurrent_version_control_enforces_unique_history_per_workspace() {
    let dav = WebDav::new(MemFs::new());
    let s = std::sync::Arc::new(Server::start(dav));
    assert_eq!(s.req("PUT", "/src", &[], "v1").status, 201);
    assert_eq!(s.req("VERSION-CONTROL", "/src", &[], "").status, 200);
    let vc_body = r#"<D:version-control xmlns:D="DAV:"><D:version><D:href>/.webdav/history/1/1</D:href></D:version></D:version-control>"#;
    for round in 0..8 {
        let ws = format!("/ws{round}");
        assert_eq!(s.req("MKWORKSPACE", &ws, &[], "").status, 201);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut handles = Vec::new();
        for leaf in ["a", "b"] {
            let s = s.clone();
            let b = barrier.clone();
            let path = format!("{ws}/{leaf}");
            handles.push(std::thread::spawn(move || {
                b.wait();
                s.req("VERSION-CONTROL", &path, &[], vc_body)
            }));
        }
        let mut results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        results.sort_by_key(|r| r.status);
        assert_eq!(
            results[0].status, 201,
            "round {round}: {:?}",
            results[0].body
        );
        assert_eq!(
            results[1].status, 409,
            "round {round}: {:?}",
            results[1].body
        );
        assert!(
            results[1]
                .body
                .contains("one-version-controlled-resource-per-history-per-workspace"),
            "{}",
            results[1].body
        );
    }
}

#[test]
fn delete_activity_refused_while_referenced() {
    let s = Server::start(WebDav::new(MemFs::new()));
    assert_eq!(s.req("PUT", "/f", &[], "v1").status, 201);
    assert_eq!(s.req("VERSION-CONTROL", "/f", &[], "").status, 200);
    assert_eq!(
        s.req("MKACTIVITY", "/.webdav/activity/a1", &[], "").status,
        201
    );
    let act_body = r#"<D:checkout xmlns:D="DAV:"><D:activity-set><D:href>/.webdav/activity/a1</D:href></D:activity-set></D:checkout>"#;
    assert_eq!(s.req("CHECKOUT", "/f", &[], act_body).status, 200);
    // Referenced by checked-out VCR: DELETE must be refused.
    let r = s.req("DELETE", "/.webdav/activity/a1", &[], "");
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.body.contains("activity-is-in-use"), "{}", r.body);
    // Check in: now version 2 references a1, so DELETE is still refused.
    assert_eq!(s.req("PUT", "/f", &[], "v2").status, 204);
    assert_eq!(s.req("CHECKIN", "/f", &[], "").status, 201);
    let r = s.req("DELETE", "/.webdav/activity/a1", &[], "");
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.body.contains("activity-is-in-use"), "{}", r.body);
    // Activity referenced only by a working resource: refused while working exists, allowed after.
    assert_eq!(
        s.req("MKACTIVITY", "/.webdav/activity/a2", &[], "").status,
        201
    );
    let wk_body = r#"<D:checkout xmlns:D="DAV:"><D:activity-set><D:href>/.webdav/activity/a2</D:href></D:activity-set></D:checkout>"#;
    let r = s.req("CHECKOUT", "/.webdav/history/1/1", &[], wk_body);
    assert_eq!(r.status, 201, "{}", r.body);
    let wk = r.header("location").unwrap().to_owned();
    let r = s.req("DELETE", "/.webdav/activity/a2", &[], "");
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.body.contains("activity-is-in-use"), "{}", r.body);
    assert_eq!(s.req("DELETE", &wk, &[], "").status, 204);
    assert_eq!(s.req("DELETE", "/.webdav/activity/a2", &[], "").status, 204);
}

#[test]
fn expand_property_respects_hide_predicate() {
    let dav = WebDav::new(MemFs::new()).hide(|name| name.starts_with('.'));
    let s = Server::start(dav);
    assert_eq!(s.req("PUT", "/a", &[], "hello").status, 201);
    assert_eq!(s.req("VERSION-CONTROL", "/a", &[], "").status, 200);
    // Direct request to hidden /.webdav/history/1 returns 404.
    assert_eq!(
        s.req("PROPFIND", "/.webdav/history/1", &[("Depth", "0")], "")
            .status,
        404
    );
    // DAV:expand-property on /a expanding version-history must not bypass hide().
    let expand = r#"<D:expand-property xmlns:D="DAV:">
        <D:property name="version-history">
            <D:property name="version-set"/>
        </D:property>
    </D:expand-property>"#;
    let r = s.req("REPORT", "/a", &[], expand);
    assert_eq!(r.status, 207, "{}", r.body);
    assert!(r.body.contains("404 Not Found"), "{}", r.body);
    assert!(!r.body.contains("<D:version-set>"), "{}", r.body);
    assert!(!r.body.contains("/.webdav/history/1/1"), "{}", r.body);
}
