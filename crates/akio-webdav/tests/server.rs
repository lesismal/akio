//! WebDAV over real HTTP/1.1 connections (ADR-212): every method against an in-memory tree and
//! a local directory, the error statuses RFC 4918 names (400, 403, 404, 405, 409, 412, 415,
//! 423, 502, 507), locks and the `If` header, dead properties, and paths that try to leave
//! the tree.
#![allow(missing_docs)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

use akio::{Backend, Config, Engine, Listener, UringConfig};
use akio_http::serve;
use akio_webdav::{LocalFs, MemFs, WebDav};

fn backend() -> Backend {
    match std::env::var("AKIO_TEST_BACKEND").as_deref() {
        Ok("uring") => Backend::IoUring({
            let mut v = UringConfig::default();
            v.strict = true;
            v
        }),
        _ => Backend::Epoll,
    }
}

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
                    .backend(backend())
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

    fn req(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Resp {
        request(self.addr(), method, path, headers, body)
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
    body: Vec<u8>,
}

impl Resp {
    fn header(&self, n: &str) -> Option<&str> {
        self.h.get(n).map(String::as_str)
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// One request on its own connection (`Connection: close`), the whole answer read.
fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Resp {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(body).unwrap();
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
        body: all[end + 4..].to_vec(),
    }
}

fn mem() -> Server {
    Server::start(WebDav::new(MemFs::new()))
}

const LOCKINFO_EXCLUSIVE: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner><D:href>http://example.org/me</D:href></D:owner></D:lockinfo>"#;

const LOCKINFO_SHARED: &str = r#"<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:shared/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>"#;

fn lock_token(r: &Resp) -> String {
    r.header("lock-token")
        .unwrap()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .to_owned()
}

#[test]
fn options() {
    let s = mem();
    let r = s.req("OPTIONS", "/", &[], b"");
    assert_eq!(r.status, 200);
    let dav = r.header("dav").unwrap();
    for class in [
        "1",
        "2",
        "access-control",
        "version-control",
        "workspace",
        "baseline",
        "activity",
    ] {
        assert!(dav.split(", ").any(|c| c == class), "{dav}");
    }
    assert_eq!(r.header("dasl"), Some("<DAV:basicsearch>"));
    for m in [
        "PROPFIND",
        "PROPPATCH",
        "MKCOL",
        "COPY",
        "MOVE",
        "LOCK",
        "UNLOCK",
    ] {
        assert!(r.header("allow").unwrap().contains(m), "{m}");
    }
    let r = s.req("OPTIONS", "*", &[], b"");
    assert_eq!(r.status, 200);
    assert_eq!(s.req("POST", "/", &[], b"x").status, 405);
}

#[test]
fn put_get_head_delete() {
    let s = mem();
    assert_eq!(s.req("PUT", "/a.txt", &[], b"hello world").status, 201);
    let r = s.req("PUT", "/a.txt", &[], b"hello webdav");
    assert_eq!(r.status, 204);
    let etag = r.header("etag").unwrap().to_owned();

    let r = s.req("GET", "/a.txt", &[], b"");
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"hello webdav");
    assert_eq!(r.header("etag"), Some(etag.as_str()));
    assert_eq!(r.header("content-type"), Some("text/plain; charset=utf-8"));
    assert!(r.header("last-modified").is_some());

    let r = s.req("HEAD", "/a.txt", &[], b"");
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-length"), Some("12"));
    assert!(r.body.is_empty());

    // Conditional requests.
    assert_eq!(
        s.req("GET", "/a.txt", &[("If-None-Match", &etag)], b"")
            .status,
        304
    );
    assert_eq!(
        s.req("PUT", "/a.txt", &[("If-Match", "\"other\"")], b"x")
            .status,
        412
    );
    assert_eq!(
        s.req("PUT", "/a.txt", &[("If-None-Match", "*")], b"x")
            .status,
        412
    );
    assert_eq!(
        s.req("PUT", "/new.txt", &[("If-Match", "*")], b"x").status,
        412
    );

    // Ranges.
    let r = s.req("GET", "/a.txt", &[("Range", "bytes=6-")], b"");
    assert_eq!(r.status, 206);
    assert_eq!(r.body, b"webdav");
    assert_eq!(r.header("content-range"), Some("bytes 6-11/12"));
    assert_eq!(
        s.req("GET", "/a.txt", &[("Range", "bytes=50-")], b"")
            .status,
        416
    );

    assert_eq!(s.req("DELETE", "/a.txt", &[], b"").status, 204);
    assert_eq!(s.req("GET", "/a.txt", &[], b"").status, 404);
    assert_eq!(s.req("DELETE", "/a.txt", &[], b"").status, 404);
}

/// An empty `PUT` (`Content-Length: 0`, as rclone and Finder send for an empty file) comes
/// with no body to stream: it is still answered, creates an empty file and empties one.
#[test]
fn put_empty() {
    let d = scratch("empty");
    let servers = [mem(), Server::start(WebDav::new(LocalFs::new(&d).unwrap()))];
    for s in &servers {
        assert_eq!(s.req("PUT", "/e", &[], b"").status, 201);
        let r = s.req("GET", "/e", &[], b"");
        assert_eq!(r.status, 200);
        assert!(r.body.is_empty());
        assert_eq!(s.req("PUT", "/f", &[], b"full").status, 201);
        assert_eq!(s.req("PUT", "/f", &[], b"").status, 204);
        assert!(s.req("GET", "/f", &[], b"").body.is_empty());
        // Still checked: no parent, and a precondition.
        assert_eq!(s.req("PUT", "/no/e", &[], b"").status, 409);
        assert_eq!(
            s.req("PUT", "/e", &[("If-None-Match", "*")], b"").status,
            412
        );
    }
    assert_eq!(std::fs::metadata(d.join("e")).unwrap().len(), 0);
    drop(servers);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn put_conflicts() {
    let s = mem();
    // No parent collection.
    assert_eq!(s.req("PUT", "/no/such/file", &[], b"x").status, 409);
    // A file as the parent.
    assert_eq!(s.req("PUT", "/f", &[], b"x").status, 201);
    assert_eq!(s.req("PUT", "/f/g", &[], b"x").status, 409);
    // A collection is not a file.
    assert_eq!(s.req("MKCOL", "/c", &[], b"").status, 201);
    assert_eq!(s.req("PUT", "/c", &[], b"x").status, 405);
    assert_eq!(
        s.req("PUT", "/x", &[("Content-Range", "bytes 0-0/1")], b"x")
            .status,
        400
    );
}

#[test]
fn mkcol() {
    let s = mem();
    assert_eq!(s.req("MKCOL", "/c", &[], b"").status, 201);
    assert_eq!(s.req("MKCOL", "/c", &[], b"").status, 405);
    assert_eq!(s.req("MKCOL", "/x/y", &[], b"").status, 409);
    assert_eq!(s.req("MKCOL", "/d", &[], b"<x/>").status, 415);
    // A collection's GET lists it.
    assert_eq!(s.req("PUT", "/c/a%20b.txt", &[], b"x").status, 201);
    let r = s.req("GET", "/c/", &[], b"");
    assert_eq!(r.status, 200);
    assert!(r.text().contains("href=\"/c/a%20b.txt\""), "{}", r.text());
}

#[test]
fn delete_collection() {
    let s = mem();
    s.req("MKCOL", "/c", &[], b"");
    s.req("MKCOL", "/c/d", &[], b"");
    s.req("PUT", "/c/d/f", &[], b"x");
    assert_eq!(s.req("DELETE", "/c", &[("Depth", "0")], b"").status, 400);
    assert_eq!(s.req("DELETE", "/c", &[], b"").status, 204);
    assert_eq!(
        s.req("PROPFIND", "/c/d/f", &[("Depth", "0")], b"").status,
        404
    );
    assert_eq!(s.req("DELETE", "/", &[], b"").status, 403);
}

#[test]
fn copy_and_move() {
    let s = mem();
    s.req("PUT", "/a", &[], b"aaa");
    let dest = |p: &str| format!("http://{}{p}", s.addr());

    assert_eq!(
        s.req("COPY", "/a", &[("Destination", &dest("/b"))], b"")
            .status,
        201
    );
    assert_eq!(s.req("GET", "/b", &[], b"").body, b"aaa");
    assert_eq!(
        s.req(
            "COPY",
            "/a",
            &[("Destination", &dest("/b")), ("Overwrite", "F")],
            b""
        )
        .status,
        412
    );
    s.req("PUT", "/a", &[], b"a2");
    assert_eq!(
        s.req("COPY", "/a", &[("Destination", &dest("/b"))], b"")
            .status,
        204
    );
    assert_eq!(s.req("GET", "/b", &[], b"").body, b"a2");

    // Collections, deep and shallow.
    s.req("MKCOL", "/c", &[], b"");
    s.req("MKCOL", "/c/sub", &[], b"");
    s.req("PUT", "/c/sub/f", &[], b"deep");
    assert_eq!(
        s.req("COPY", "/c", &[("Destination", &dest("/c2"))], b"")
            .status,
        201
    );
    assert_eq!(s.req("GET", "/c2/sub/f", &[], b"").body, b"deep");
    assert_eq!(
        s.req(
            "COPY",
            "/c",
            &[("Destination", &dest("/c3")), ("Depth", "0")],
            b""
        )
        .status,
        201
    );
    assert_eq!(s.req("PROPFIND", "/c3", &[("Depth", "0")], b"").status, 207);
    assert_eq!(s.req("GET", "/c3/sub/f", &[], b"").status, 404);

    // MOVE takes the tree along.
    assert_eq!(
        s.req("MOVE", "/c", &[("Destination", &dest("/m"))], b"")
            .status,
        201
    );
    assert_eq!(s.req("GET", "/m/sub/f", &[], b"").body, b"deep");
    assert_eq!(s.req("GET", "/c/sub/f", &[], b"").status, 404);
    assert_eq!(
        s.req(
            "MOVE",
            "/m",
            &[("Destination", &dest("/n")), ("Depth", "0")],
            b""
        )
        .status,
        400
    );
    // Over an existing resource.
    assert_eq!(
        s.req("MOVE", "/a", &[("Destination", &dest("/b"))], b"")
            .status,
        204
    );
    assert_eq!(s.req("GET", "/a", &[], b"").status, 404);

    // Errors.
    assert_eq!(s.req("COPY", "/b", &[], b"").status, 400);
    assert_eq!(
        s.req("COPY", "/nope", &[("Destination", &dest("/z"))], b"")
            .status,
        404
    );
    assert_eq!(
        s.req(
            "COPY",
            "/b",
            &[("Destination", "http://other.example/z")],
            b""
        )
        .status,
        502
    );
    assert_eq!(
        s.req("COPY", "/b", &[("Destination", &dest("/b"))], b"")
            .status,
        403
    );
    assert_eq!(
        s.req("MOVE", "/m", &[("Destination", &dest("/m/in"))], b"")
            .status,
        403
    );
    assert_eq!(
        s.req("COPY", "/b", &[("Destination", &dest("/x/y"))], b"")
            .status,
        409
    );
    assert_eq!(
        s.req("COPY", "/b", &[("Destination", "/relative-ok")], b"")
            .status,
        201
    );
    assert_eq!(
        s.req(
            "COPY",
            "/b",
            &[("Overwrite", "maybe"), ("Destination", "/q")],
            b""
        )
        .status,
        400
    );
}

const PROPFIND_SOME: &str = r#"<?xml version="1.0"?>
<D:propfind xmlns:D="DAV:" xmlns:Z="urn:z"><D:prop><D:getcontentlength/><D:resourcetype/><Z:missing/></D:prop></D:propfind>"#;

#[test]
fn propfind() {
    let s = mem();
    s.req("MKCOL", "/c", &[], b"");
    s.req("PUT", "/c/f.html", &[], b"<p>hi</p>");
    s.req("MKCOL", "/c/d", &[], b"");
    s.req("PUT", "/c/d/deeper", &[], b"x");

    // allprop (an empty body), depth 0 on a file.
    let r = s.req("PROPFIND", "/c/f.html", &[("Depth", "0")], b"");
    assert_eq!(r.status, 207);
    let t = r.text();
    assert!(t.contains("<D:href>/c/f.html</D:href>"), "{t}");
    assert!(
        t.contains("<D:getcontentlength>9</D:getcontentlength>"),
        "{t}"
    );
    assert!(
        t.contains("<D:getcontenttype>text/html; charset=utf-8</D:getcontenttype>"),
        "{t}"
    );
    assert!(t.contains("<D:getetag>"), "{t}");
    assert!(t.contains("<D:getlastmodified>"), "{t}");
    assert!(t.contains("<D:creationdate>"), "{t}");
    assert!(t.contains("<D:supportedlock><D:lockentry>"), "{t}");
    assert!(t.contains("HTTP/1.1 200 OK"), "{t}");

    // Depth 1 on a collection: itself and its members, not below.
    let r = s.req("PROPFIND", "/c", &[("Depth", "1")], b"");
    let t = r.text();
    assert_eq!(t.matches("<D:response>").count(), 3, "{t}");
    assert!(t.contains("<D:href>/c/</D:href>"), "{t}");
    assert!(t.contains("<D:href>/c/d/</D:href>"), "{t}");
    assert!(
        t.contains("<D:resourcetype><D:collection/></D:resourcetype>"),
        "{t}"
    );
    assert!(!t.contains("deeper"), "{t}");

    // Infinity (the default).
    let t = s.req("PROPFIND", "/c", &[], b"").text();
    assert_eq!(t.matches("<D:response>").count(), 4, "{t}");

    // Named properties: found ones 200, unknown ones 404.
    let r = s.req(
        "PROPFIND",
        "/c/f.html",
        &[("Depth", "0")],
        PROPFIND_SOME.as_bytes(),
    );
    let t = r.text();
    assert!(
        t.contains("<D:getcontentlength>9</D:getcontentlength><D:resourcetype/>"),
        "{t}"
    );
    assert!(
        t.contains("<missing xmlns=\"urn:z\"/></D:prop><D:status>HTTP/1.1 404 Not Found"),
        "{t}"
    );

    // propname: names without values.
    let body = r#"<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>"#;
    let t = s
        .req("PROPFIND", "/c/f.html", &[("Depth", "0")], body.as_bytes())
        .text();
    assert!(t.contains("<D:getcontentlength/>"), "{t}");

    // Errors.
    assert_eq!(s.req("PROPFIND", "/nope", &[], b"").status, 404);
    assert_eq!(s.req("PROPFIND", "/c", &[("Depth", "2")], b"").status, 400);
    assert_eq!(s.req("PROPFIND", "/c", &[], b"<D:propfind").status, 400);
    assert_eq!(s.req("PROPFIND", "/c", &[], b"<x/>").status, 400);
}

#[test]
fn propfind_finite_depth() {
    let s = Server::start(WebDav::new(MemFs::new()).allow_infinite_depth(false));
    let r = s.req("PROPFIND", "/", &[], b"");
    assert_eq!(r.status, 403);
    assert!(r.text().contains("propfind-finite-depth"));
    assert_eq!(s.req("PROPFIND", "/", &[("Depth", "1")], b"").status, 207);
}

#[test]
fn proppatch() {
    let s = mem();
    s.req("PUT", "/f", &[], b"x");
    let set = r#"<?xml version="1.0"?>
<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:z">
  <D:set><D:prop><Z:author>Ann &amp; Bo</Z:author><Z:tree><Z:leaf a="1">中</Z:leaf></Z:tree><D:displayname>F</D:displayname></D:prop></D:set>
</D:propertyupdate>"#;
    let r = s.req("PROPPATCH", "/f", &[], set.as_bytes());
    assert_eq!(r.status, 207);
    assert!(
        r.text().contains("<author xmlns=\"urn:z\"/>"),
        "{}",
        r.text()
    );
    assert!(r.text().contains("HTTP/1.1 200 OK"));

    let get = r#"<D:propfind xmlns:D="DAV:" xmlns:Z="urn:z"><D:prop><Z:author/><Z:tree/><D:displayname/></D:prop></D:propfind>"#;
    let t = s
        .req("PROPFIND", "/f", &[("Depth", "0")], get.as_bytes())
        .text();
    assert!(
        t.contains("<author xmlns=\"urn:z\">Ann &amp; Bo</author>"),
        "{t}"
    );
    assert!(
        t.contains("<tree xmlns=\"urn:z\"><leaf a=\"1\">中</leaf></tree>"),
        "{t}"
    );
    assert!(
        t.contains("<displayname xmlns=\"DAV:\">F</displayname>"),
        "{t}"
    );

    // A protected property fails the whole request: 403 for it, 424 for the rest, no change.
    let bad = r#"<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:z">
  <D:remove><D:prop><Z:author/></D:prop></D:remove>
  <D:set><D:prop><D:getetag>x</D:getetag></D:prop></D:set>
</D:propertyupdate>"#;
    let t = s.req("PROPPATCH", "/f", &[], bad.as_bytes()).text();
    assert!(
        t.contains("<D:getetag/></D:prop><D:status>HTTP/1.1 403 Forbidden"),
        "{t}"
    );
    assert!(
        t.contains("<author xmlns=\"urn:z\"/></D:prop><D:status>HTTP/1.1 424 Failed Dependency"),
        "{t}"
    );
    let t = s
        .req("PROPFIND", "/f", &[("Depth", "0")], get.as_bytes())
        .text();
    assert!(t.contains("Ann &amp; Bo"), "{t}");

    // Remove, then the property is gone.
    let rm = r#"<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:z"><D:remove><D:prop><Z:author/></D:prop></D:remove></D:propertyupdate>"#;
    assert_eq!(s.req("PROPPATCH", "/f", &[], rm.as_bytes()).status, 207);
    let t = s
        .req("PROPFIND", "/f", &[("Depth", "0")], get.as_bytes())
        .text();
    assert!(
        t.contains("<author xmlns=\"urn:z\"/></D:prop><D:status>HTTP/1.1 404"),
        "{t}"
    );

    // Dead properties follow COPY and MOVE, and go with DELETE.
    let dest = format!("http://{}/g", s.addr());
    s.req("COPY", "/f", &[("Destination", &dest)], b"");
    let t = s
        .req("PROPFIND", "/g", &[("Depth", "0")], get.as_bytes())
        .text();
    assert!(t.contains("<leaf a=\"1\">中</leaf>"), "{t}");
    s.req("DELETE", "/g", &[], b"");
    s.req("PUT", "/g", &[], b"y");
    let t = s
        .req("PROPFIND", "/g", &[("Depth", "0")], get.as_bytes())
        .text();
    assert!(!t.contains("leaf"), "{t}");

    assert_eq!(s.req("PROPPATCH", "/nope", &[], set.as_bytes()).status, 404);
    assert_eq!(s.req("PROPPATCH", "/f", &[], b"junk").status, 400);
}

#[test]
fn exclusive_lock() {
    let s = mem();
    s.req("PUT", "/f", &[], b"x");
    let r = s.req(
        "LOCK",
        "/f",
        &[("Timeout", "Second-600")],
        LOCKINFO_EXCLUSIVE.as_bytes(),
    );
    assert_eq!(r.status, 200);
    let token = lock_token(&r);
    assert!(token.starts_with("urn:uuid:"));
    let t = r.text();
    assert!(
        t.contains("<D:lockscope><D:exclusive/></D:lockscope>"),
        "{t}"
    );
    assert!(t.contains("<D:timeout>Second-"), "{t}");
    assert!(
        t.contains("<owner xmlns=\"DAV:\"><href>http://example.org/me</href></owner>"),
        "{t}"
    );
    assert!(t.contains(&token));

    // Changes without the token: 423.
    let r = s.req("PUT", "/f", &[], b"y");
    assert_eq!(r.status, 423);
    assert!(r.text().contains("lock-token-submitted"));
    assert_eq!(s.req("DELETE", "/f", &[], b"").status, 423);
    let dest = format!("http://{}/g", s.addr());
    assert_eq!(
        s.req("MOVE", "/f", &[("Destination", &dest)], b"").status,
        423
    );
    let pp = r#"<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><x xmlns="urn:x">1</x></D:prop></D:set></D:propertyupdate>"#;
    assert_eq!(s.req("PROPPATCH", "/f", &[], pp.as_bytes()).status, 423);
    // Reads are not affected.
    assert_eq!(s.req("GET", "/f", &[], b"").status, 200);
    // A second exclusive or shared lock conflicts.
    let r = s.req("LOCK", "/f", &[], LOCKINFO_EXCLUSIVE.as_bytes());
    assert_eq!(r.status, 423);
    assert!(r.text().contains("no-conflicting-lock"));
    assert_eq!(
        s.req("LOCK", "/f", &[], LOCKINFO_SHARED.as_bytes()).status,
        423
    );

    // With the token, as RFC 4918's If header submits it.
    let iff = format!("(<{token}>)");
    assert_eq!(s.req("PUT", "/f", &[("If", &iff)], b"y").status, 204);
    assert_eq!(
        s.req("PROPPATCH", "/f", &[("If", &iff)], pp.as_bytes())
            .status,
        207
    );
    // A token and the resource's entity tag together.
    let etag = s
        .req("HEAD", "/f", &[], b"")
        .header("etag")
        .unwrap()
        .to_owned();
    let both = format!("(<{token}> [{etag}])");
    assert_eq!(s.req("PUT", "/f", &[("If", &both)], b"z").status, 204);
    // A stale entity tag fails the precondition.
    assert_eq!(s.req("PUT", "/f", &[("If", &both)], b"z").status, 412);
    // A list that holds without submitting the token: 423.
    let not = "(<urn:uuid:00000000-0000-4000-8000-000000000000>) (Not <DAV:no-lock>)";
    assert_eq!(s.req("PUT", "/f", &[("If", not)], b"z").status, 423);
    // No list holds: 412.
    assert_eq!(
        s.req("PUT", "/f", &[("If", "(<DAV:no-lock>)")], b"z")
            .status,
        412
    );
    // A malformed If header: 400.
    assert_eq!(s.req("PUT", "/f", &[("If", "garbage")], b"z").status, 400);
    // Tagged with the resource's URL.
    let tagged = format!("<http://{}/f> (<{token}>)", s.addr());
    assert_eq!(s.req("PUT", "/f", &[("If", &tagged)], b"t").status, 204);

    // The lock shows in PROPFIND.
    let body = r#"<D:propfind xmlns:D="DAV:"><D:prop><D:lockdiscovery/></D:prop></D:propfind>"#;
    let t = s
        .req("PROPFIND", "/f", &[("Depth", "0")], body.as_bytes())
        .text();
    assert!(t.contains(&token), "{t}");

    // Refresh: no body, the token in If.
    let r = s.req(
        "LOCK",
        "/f",
        &[("If", &iff), ("Timeout", "Second-100")],
        b"",
    );
    assert_eq!(r.status, 200);
    assert!(r.text().contains("<D:timeout>Second-10"), "{}", r.text());
    assert_eq!(s.req("LOCK", "/f", &[], b"").status, 412);

    // UNLOCK with a token that is not this resource's: 409; with its own: 204.
    s.req("PUT", "/other", &[], b"o");
    let r = s.req(
        "UNLOCK",
        "/other",
        &[("Lock-Token", &format!("<{token}>"))],
        b"",
    );
    assert_eq!(r.status, 409);
    assert_eq!(s.req("UNLOCK", "/f", &[], b"").status, 400);
    assert_eq!(
        s.req(
            "UNLOCK",
            "/f",
            &[("Lock-Token", &format!("<{token}>"))],
            b""
        )
        .status,
        204
    );
    assert_eq!(s.req("PUT", "/f", &[], b"free").status, 204);
}

#[test]
fn shared_locks_and_unmapped_urls() {
    let s = mem();
    s.req("PUT", "/f", &[], b"x");
    let a = s.req("LOCK", "/f", &[("Depth", "0")], LOCKINFO_SHARED.as_bytes());
    let b = s.req("LOCK", "/f", &[("Depth", "0")], LOCKINFO_SHARED.as_bytes());
    assert_eq!((a.status, b.status), (200, 200));
    assert_ne!(lock_token(&a), lock_token(&b));
    assert_eq!(
        s.req("LOCK", "/f", &[], LOCKINFO_EXCLUSIVE.as_bytes())
            .status,
        423
    );
    // Either holder's token will do.
    let iff = format!("(<{}>)", lock_token(&b));
    assert_eq!(s.req("PUT", "/f", &[("If", &iff)], b"y").status, 204);

    // Locking an unmapped URL makes an empty resource.
    let r = s.req("LOCK", "/new", &[], LOCKINFO_EXCLUSIVE.as_bytes());
    assert_eq!(r.status, 201);
    let g = s.req("GET", "/new", &[], b"");
    assert_eq!((g.status, g.body.len()), (200, 0));
    assert_eq!(
        s.req("LOCK", "/x/y", &[], LOCKINFO_EXCLUSIVE.as_bytes())
            .status,
        409
    );
    assert_eq!(
        s.req("LOCK", "/f", &[("Depth", "1")], LOCKINFO_SHARED.as_bytes())
            .status,
        400
    );
    assert_eq!(
        s.req("LOCK", "/f", &[], b"<D:lockinfo xmlns:D=\"DAV:\"/>")
            .status,
        400
    );
}

#[test]
fn collection_locks() {
    let s = mem();
    s.req("MKCOL", "/c", &[], b"");
    s.req("PUT", "/c/f", &[], b"x");
    let r = s.req("LOCK", "/c", &[], LOCKINFO_EXCLUSIVE.as_bytes());
    assert_eq!(r.status, 200);
    let token = lock_token(&r);
    // A deep lock covers the members, new ones too.
    assert_eq!(s.req("PUT", "/c/f", &[], b"y").status, 423);
    assert_eq!(s.req("PUT", "/c/g", &[], b"y").status, 423);
    assert_eq!(s.req("MKCOL", "/c/d", &[], b"").status, 423);
    // A lock below it conflicts.
    assert_eq!(
        s.req("LOCK", "/c/f", &[], LOCKINFO_SHARED.as_bytes())
            .status,
        423
    );
    // Deleting an ancestor touches it.
    s.req("MKCOL", "/c2", &[], b"");
    let dest = format!("http://{}/c2/x", s.addr());
    assert_eq!(
        s.req("COPY", "/c/f", &[("Destination", &dest)], b"").status,
        201
    );
    let into = format!("http://{}/c/copied", s.addr());
    assert_eq!(
        s.req("COPY", "/c2/x", &[("Destination", &into)], b"")
            .status,
        423
    );
    // The token tagged with the collection's URL.
    let tagged = format!("<http://{}/c/> (<{token}>)", s.addr());
    assert_eq!(
        s.req(
            "COPY",
            "/c2/x",
            &[("Destination", &into), ("If", &tagged)],
            b""
        )
        .status,
        201
    );
    let iff = format!("(<{token}>)");
    assert_eq!(s.req("PUT", "/c/g", &[("If", &iff)], b"y").status, 201);
    // DELETE of the locked collection with its token drops the lock too.
    assert_eq!(s.req("DELETE", "/c", &[("If", &iff)], b"").status, 204);
    assert_eq!(s.req("MKCOL", "/c", &[], b"").status, 201);
    assert_eq!(s.req("PUT", "/c/f", &[], b"z").status, 201);

    // A depth-0 lock on a collection protects its membership, not its members' content.
    let r = s.req(
        "LOCK",
        "/c",
        &[("Depth", "0")],
        LOCKINFO_EXCLUSIVE.as_bytes(),
    );
    assert_eq!(r.status, 200);
    assert_eq!(s.req("PUT", "/c/f", &[], b"content").status, 204);
    assert_eq!(s.req("PUT", "/c/new", &[], b"member").status, 423);
    assert_eq!(s.req("DELETE", "/c/f", &[], b"").status, 423);
}

#[test]
fn storage_full() {
    let s = Server::start(WebDav::new(MemFs::with_capacity(16)));
    assert_eq!(s.req("PUT", "/a", &[], b"0123456789").status, 201);
    assert_eq!(s.req("PUT", "/b", &[], b"0123456789").status, 507);
    let dest = format!("http://{}/c", s.addr());
    assert_eq!(
        s.req("COPY", "/a", &[("Destination", &dest)], b"").status,
        507
    );
}

#[test]
fn paths_stay_in_the_tree() {
    let s = mem();
    s.req("PUT", "/f", &[], b"x");
    for p in [
        "/../f",
        "/a/../../f",
        "/%2e%2e/f",
        "/%2E%2E/%2e%2e/etc/passwd",
    ] {
        let st = s.req("GET", p, &[], b"").status;
        assert!(st == 403 || st == 400, "{p}: {st}");
    }
    assert_eq!(s.req("GET", "/a%2Fb", &[], b"").status, 400);
    assert_eq!(s.req("GET", "/a%00", &[], b"").status, 400);
    // `..` that stays inside is normalized.
    assert_eq!(s.req("GET", "/x/../f", &[], b"").status, 200);
    let dest = format!("http://{}/../../escape", s.addr());
    assert_eq!(
        s.req("COPY", "/f", &[("Destination", &dest)], b"").status,
        403
    );
    // Names with spaces and non-ASCII letters round-trip through hrefs.
    assert_eq!(s.req("PUT", "/%E4%B8%AD%20x", &[], b"zh").status, 201);
    let t = s.req("PROPFIND", "/", &[("Depth", "1")], b"").text();
    assert!(t.contains("<D:href>/%E4%B8%AD%20x</D:href>"), "{t}");
}

#[test]
fn mount_prefix() {
    let s = Server::start(WebDav::new(MemFs::new()).prefix("/dav/"));
    assert_eq!(s.req("PUT", "/dav/f", &[], b"x").status, 201);
    assert_eq!(s.req("GET", "/dav/f", &[], b"").body, b"x");
    assert_eq!(s.req("GET", "/f", &[], b"").status, 404);
    assert_eq!(s.req("GET", "/davf", &[], b"").status, 404);
    let t = s.req("PROPFIND", "/dav", &[("Depth", "1")], b"").text();
    assert!(t.contains("<D:href>/dav/</D:href>"), "{t}");
    assert!(t.contains("<D:href>/dav/f</D:href>"), "{t}");
    let outside = format!("http://{}/elsewhere/g", s.addr());
    assert_eq!(
        s.req("COPY", "/dav/f", &[("Destination", &outside)], b"")
            .status,
        502
    );
    let inside = format!("http://{}/dav/g", s.addr());
    assert_eq!(
        s.req("COPY", "/dav/f", &[("Destination", &inside)], b"")
            .status,
        201
    );
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("akio-webdav-it-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn local_directory() {
    let d = scratch("local");
    let root = d.join("root");
    std::fs::create_dir_all(&root).unwrap();
    let s = Server::start(WebDav::new(LocalFs::new(&root).unwrap()));
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    assert_eq!(s.req("MKCOL", "/docs", &[], b"").status, 201);
    assert_eq!(s.req("PUT", "/docs/big.bin", &[], &big).status, 201);
    assert_eq!(std::fs::read(root.join("docs/big.bin")).unwrap(), big);
    // Sent from the file.
    let r = s.req("GET", "/docs/big.bin", &[], b"");
    assert_eq!(r.status, 200);
    assert_eq!(r.body, big);
    let r = s.req("GET", "/docs/big.bin", &[("Range", "bytes=1000-1999")], b"");
    assert_eq!(r.status, 206);
    assert_eq!(r.body, &big[1000..2000]);

    let dest = format!("http://{}/moved", s.addr());
    assert_eq!(
        s.req("MOVE", "/docs", &[("Destination", &dest)], b"")
            .status,
        201
    );
    assert!(root.join("moved/big.bin").is_file());
    assert!(!root.join("docs").exists());
    let t = s.req("PROPFIND", "/moved", &[("Depth", "1")], b"").text();
    assert!(
        t.contains("<D:getcontentlength>200000</D:getcontentlength>"),
        "{t}"
    );
    assert_eq!(s.req("DELETE", "/moved", &[], b"").status, 204);
    assert!(!root.join("moved").exists());

    // A link out of the root serves nothing.
    #[cfg(unix)]
    {
        let outside = d.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret"), b"s").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("out")).unwrap();
        assert_eq!(s.req("GET", "/out/secret", &[], b"").status, 403);
        assert_eq!(s.req("PUT", "/out/new", &[], b"n").status, 403);
        assert!(!outside.join("new").exists());
        let t = s.req("PROPFIND", "/", &[("Depth", "1")], b"").text();
        assert!(!t.contains("/out"), "{t}");
    }
    drop(s);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn handle_in_process() {
    let dav = WebDav::new(MemFs::new());
    let mut req = akio_http::Request::new(akio_http::Method::Put, "/x");
    req.body = b"in process".to_vec();
    assert_eq!(dav.handle(&req).status, 201);
    let req = akio_http::Request::new(akio_http::Method::parse("PROPFIND"), "/x");
    let r = dav.handle(&req);
    assert_eq!(r.status, 207);
    assert!(String::from_utf8_lossy(&r.body).contains("<D:getcontentlength>10<"));
}

/// The body of a chunked answer, its chunks joined.
fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let eol = b.windows(2).position(|w| w == b"\r\n").unwrap();
        let line = std::str::from_utf8(&b[..eol]).unwrap();
        let n = usize::from_str_radix(line.split(';').next().unwrap().trim(), 16).unwrap();
        b = &b[eol + 2..];
        if n == 0 {
            return out;
        }
        out.extend_from_slice(&b[..n]);
        b = &b[n + 2..];
    }
}

/// A streamed answer's body: chunked, or (on a connection the client closes after it) up to the
/// close.
fn streamed(r: &Resp) -> Vec<u8> {
    assert_eq!(r.header("content-length"), None);
    match r.header("transfer-encoding") {
        Some("chunked") => dechunk(&r.body),
        _ => r.body.clone(),
    }
}

/// A tree in memory with `n` files in `/d`, made in process.
fn tree(n: usize) -> WebDav {
    let dav = WebDav::new(MemFs::new());
    let mk = akio_http::Request::new(akio_http::Method::parse("MKCOL"), "/d");
    assert_eq!(dav.handle(&mk).status, 201);
    for i in 0..n {
        let mut put = akio_http::Request::new(akio_http::Method::Put, format!("/d/file-{i:05}"));
        put.body = format!("file {i}").into_bytes();
        assert_eq!(dav.handle(&put).status, 201);
    }
    dav
}

fn propfind_in_process(dav: &WebDav, path: &str) -> Vec<u8> {
    let mut req = akio_http::Request::new(akio_http::Method::parse("PROPFIND"), path);
    req.headers.set("depth", "1");
    let r = dav.handle(&req);
    assert_eq!(r.status, 207);
    r.body
}

#[test]
fn a_large_multistatus_is_streamed() {
    // Past 256 resources the multistatus is streamed, a piece at a time (chunked, or here up to
    // the close the client asked for), the same bytes as the answer built whole; a small one
    // keeps its length.
    let dav = tree(1000);
    let whole = propfind_in_process(&dav, "/d/");
    let s = Server::start(dav);
    let r = s.req("PROPFIND", "/d/", &[("Depth", "1")], b"");
    assert_eq!(r.status, 207);
    assert_eq!(
        r.header("content-type"),
        Some("application/xml; charset=utf-8")
    );
    let body = streamed(&r);
    assert_eq!(body.len(), whole.len());
    assert!(body == whole);
    let t = String::from_utf8(body).unwrap();
    assert_eq!(t.matches("<D:response>").count(), 1001);
    assert!(
        t.ends_with("</D:response></D:multistatus>"),
        "{}",
        &t[t.len() - 80..]
    );

    // On a connection kept open: chunked.
    let mut c = TcpStream::connect(s.addr()).unwrap();
    c.write_all(b"PROPFIND /d/ HTTP/1.1\r\nHost: x\r\nDepth: 1\r\nContent-Length: 0\r\n\r\nOPTIONS / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
        .unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut all = Vec::new();
    c.read_to_end(&mut all).unwrap();
    let end = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&all[..end]).to_ascii_lowercase();
    assert!(head.contains("transfer-encoding: chunked"), "{head}");
    let rest = &all[end + 4..];
    let body = dechunk(rest);
    assert!(body == whole);
    // The pipelined request after it is answered after it.
    let tail = String::from_utf8_lossy(&rest[rest.len() - 2000.min(rest.len())..]).into_owned();
    assert!(tail.contains("HTTP/1.1 200"), "{tail}");

    let r = s.req("PROPFIND", "/d/file-00001", &[("Depth", "1")], b"");
    assert_eq!(r.status, 207);
    assert!(r.header("content-length").is_some());
    assert_eq!(r.header("transfer-encoding"), None);
}

#[test]
fn a_streamed_multistatus_past_the_bound_ends_507() {
    let dav = tree(1000).max_propfind_responses(300);
    let s = Server::start(dav);
    let r = s.req("PROPFIND", "/d/", &[("Depth", "1")], b"");
    assert_eq!(r.status, 207);
    let t = String::from_utf8(streamed(&r)).unwrap();
    assert_eq!(t.matches("<D:response>").count(), 301);
    assert!(
        t.ends_with("<D:response><D:href>/d/</D:href><D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response></D:multistatus>"),
        "{}",
        &t[t.len() - 200..]
    );
}

#[test]
fn a_slow_reader_holds_neither_writers_nor_the_answer() {
    // A client that does not read its multistatus (several MB, far past what is queued before
    // the writing waits) holds no region: a PUT into the listed collection is answered at once.
    // Read later, the multistatus is whole.
    let dav = tree(5000);
    let whole = propfind_in_process(&dav, "/d/");
    let s = Server::start(dav);
    let mut slow = TcpStream::connect(s.addr()).unwrap();
    slow.write_all(
        format!(
            "PROPFIND /d/ HTTP/1.1\r\nHost: {}\r\nDepth: 1\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            s.addr()
        )
        .as_bytes(),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let t0 = std::time::Instant::now();
    assert_eq!(s.req("PUT", "/d/new", &[], b"new").status, 201);
    assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
    slow.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut all = Vec::new();
    slow.read_to_end(&mut all).unwrap();
    let end = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    assert!(String::from_utf8_lossy(&all[..end]).contains("207"));
    let body = all[end + 4..].to_vec();
    // Listed before the PUT: `/d/new` is not in it.
    assert!(body == whole);
}

#[test]
fn a_client_gone_mid_multistatus() {
    let s = Server::start(tree(5000));
    for _ in 0..4 {
        let mut c = TcpStream::connect(s.addr()).unwrap();
        c.write_all(
            format!(
                "PROPFIND /d/ HTTP/1.1\r\nHost: {}\r\nDepth: 1\r\nContent-Length: 0\r\n\r\n",
                s.addr()
            )
            .as_bytes(),
        )
        .unwrap();
        let mut some = [0u8; 4096];
        let _ = c.read(&mut some).unwrap();
        drop(c);
    }
    std::thread::sleep(Duration::from_millis(200));
    let r = s.req("PROPFIND", "/d/", &[("Depth", "1")], b"");
    assert_eq!(r.status, 207);
    assert_eq!(
        String::from_utf8(streamed(&r))
            .unwrap()
            .matches("<D:response>")
            .count(),
        5001
    );
}

#[test]
fn slow_readers_hold_no_worker_of_a_given_pool() {
    // One worker: two clients that do not read their multistatus leave it free, a PUT is
    // answered meanwhile, and both multistatus come whole once read.
    use akio_pool::{Pool, PoolConfig};
    let pool = Pool::new({
        let mut c = PoolConfig::default();
        c.min_threads = 1;
        c.max_threads = 1;
        c.queue_capacity = 16;
        c.name = "dav-slow".into();
        c
    });
    let dav = tree(5000);
    let whole = propfind_in_process(&dav, "/d/");
    let s = Server::start(dav.pool(pool, Duration::from_secs(2)));
    let ask = || {
        let mut c = TcpStream::connect(s.addr()).unwrap();
        c.write_all(
            b"PROPFIND /d/ HTTP/1.1\r\nHost: x\r\nDepth: 1\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        )
        .unwrap();
        c
    };
    let slow = [ask(), ask()];
    std::thread::sleep(Duration::from_millis(300));
    let t0 = std::time::Instant::now();
    assert_eq!(s.req("PUT", "/other", &[], b"x").status, 201);
    let scale: u64 = std::env::var("AKIO_TEST_TIMEOUT_SCALE")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(1);
    assert!(
        t0.elapsed() < Duration::from_secs(scale),
        "{:?}",
        t0.elapsed()
    );
    for mut c in slow {
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut all = Vec::new();
        c.read_to_end(&mut all).unwrap();
        let end = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        assert!(all[end + 4..] == whole[..]);
    }
}
