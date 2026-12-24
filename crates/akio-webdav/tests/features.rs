//! ADR-213 over real HTTP/1.1 connections: streamed `PUT`s (large, bounded, failing, held
//! while another request runs), multipart ranges, quota properties, access control with Basic
//! authentication, SEARCH, versioning, and state that outlives the server.
#![allow(missing_docs)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use akio::{Config, Engine, Listener};
use akio_http::serve;
use akio_webdav::{
    Ace, Content, DavPath, FileSystem, LocalFs, MemFs, Metadata, Principal, Privilege, WebDav,
};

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

fn head(
    method: &str,
    path: &str,
    addr: SocketAddr,
    headers: &[(&str, &str)],
    len: usize,
) -> String {
    let mut h = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {len}\r\n"
    );
    for (k, v) in headers {
        h.push_str(&format!("{k}: {v}\r\n"));
    }
    h.push_str("\r\n");
    h
}

fn read_resp(s: &mut TcpStream) -> Resp {
    // Up to the end or a reset (a server that answers before taking the whole body may
    // close on the rest).
    let mut all = Vec::new();
    let mut buf = vec![0u8; 64 << 10];
    loop {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => all.extend_from_slice(&buf[..n]),
        }
    }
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

fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Resp {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    s.write_all(head(method, path, addr, headers, body.len()).as_bytes())
        .unwrap();
    // The body from another thread, so an early answer is read while it is still going.
    let mut w = s.try_clone().unwrap();
    let body = body.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = w.write_all(&body);
    });
    let r = read_resp(&mut s);
    drop(s);
    let _ = writer.join();
    r
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("akio-webdav-ft-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 % 251) as u8).collect()
}

fn basic(user: &str, pass: &str) -> String {
    format!(
        "Basic {}",
        akio_crypto::base64::STANDARD.encode(format!("{user}:{pass}"))
    )
}

// --- Streamed PUT ----------------------------------------------------------------------------

#[test]
fn large_put_streams_to_disk() {
    let d = scratch("large");
    let s = Server::start(WebDav::new(LocalFs::new(&d).unwrap()));
    // Far past HttpConfig's default 1 MiB body bound, which no longer applies to PUT.
    let big = pattern(24 << 20);
    assert_eq!(s.req("PUT", "/big.bin", &[], &big).status, 201);
    assert_eq!(std::fs::read(d.join("big.bin")).unwrap(), big);
    // Chunked too.
    let mut c = TcpStream::connect(s.addr()).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    write!(
        c,
        "PUT /chunked HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n",
        s.addr()
    )
    .unwrap();
    for part in big.chunks(1 << 20).take(3) {
        write!(c, "{:x}\r\n", part.len()).unwrap();
        c.write_all(part).unwrap();
        c.write_all(b"\r\n").unwrap();
    }
    c.write_all(b"0\r\n\r\n").unwrap();
    assert_eq!(read_resp(&mut c).status, 201);
    assert_eq!(std::fs::read(d.join("chunked")).unwrap(), &big[..3 << 20]);
    // No partial files left behind, and none listed.
    let names: Vec<String> = std::fs::read_dir(&d)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(names.iter().all(|n| !n.starts_with(".~akio")), "{names:?}");
    drop(s);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn bounded_and_failing_puts_leave_the_file() {
    let d = scratch("bounded");
    std::fs::write(d.join("f"), b"original").unwrap();
    let s = Server::start(WebDav::new(LocalFs::new(&d).unwrap()).max_put_bytes(1 << 20));
    assert_eq!(s.req("PUT", "/f", &[], &pattern(2 << 20)).status, 413);
    assert_eq!(std::fs::read(d.join("f")).unwrap(), b"original");
    assert!(std::fs::read_dir(&d).unwrap().count() == 1);
    drop(s);

    let s = Server::start(WebDav::new(MemFs::with_capacity(1 << 20)));
    assert_eq!(s.req("PUT", "/f", &[], b"original").status, 201);
    assert_eq!(s.req("PUT", "/f", &[], &pattern(3 << 20)).status, 507);
    assert_eq!(s.req("GET", "/f", &[], b"").body, b"original");
    let _ = std::fs::remove_dir_all(&d);
}

/// [`MemFs`] without a [`FileWriter`](akio_webdav::FileWriter): `PUT` bodies are gathered in
/// memory.
struct NoWriter(MemFs);

impl FileSystem for NoWriter {
    fn metadata(&self, p: &DavPath) -> std::io::Result<Metadata> {
        self.0.metadata(p)
    }
    fn read_dir(&self, p: &DavPath) -> std::io::Result<Vec<String>> {
        self.0.read_dir(p)
    }
    fn read(&self, p: &DavPath) -> std::io::Result<Content> {
        self.0.read(p)
    }
    fn write(&self, p: &DavPath, data: &[u8]) -> std::io::Result<()> {
        self.0.write(p, data)
    }
    fn create_dir(&self, p: &DavPath) -> std::io::Result<()> {
        self.0.create_dir(p)
    }
    fn remove_file(&self, p: &DavPath) -> std::io::Result<()> {
        self.0.remove_file(p)
    }
    fn remove_dir(&self, p: &DavPath) -> std::io::Result<()> {
        self.0.remove_dir(p)
    }
    fn rename(&self, from: &DavPath, to: &DavPath) -> std::io::Result<()> {
        self.0.rename(from, to)
    }
}

/// Reads one response off `s` and returns its status line.
fn status_line(s: &mut TcpStream) -> String {
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    while !got.windows(2).any(|w| w == b"\r\n") {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    let end = got
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(got.len());
    String::from_utf8_lossy(&got[..end]).into_owned()
}

#[test]
fn puts_gathered_in_memory_are_bounded_without_max_put() {
    // 64 MiB: the bound of a body held whole when `max_put_bytes` sets none.
    const BOUND: usize = 64 << 20;
    // A working resource's body is gathered before the request is checked: one declared
    // past the bound is refused before any of it is read, from anyone.
    let s = Server::start(WebDav::new(MemFs::new()));
    let mut c = TcpStream::connect(s.addr()).unwrap();
    c.write_all(head("PUT", "/f?version=1", s.addr(), &[], BOUND + 1).as_bytes())
        .unwrap();
    let line = status_line(&mut c);
    assert!(line.starts_with("HTTP/1.1 413"), "{line}");
    // At the bound it is read (and then refused for what it is: a version).
    assert_ne!(s.req("PUT", "/f?version=1", &[], &[0u8; 16]).status, 413);

    // A file system without a writer gathers the body after the check: under the bound it
    // is stored, past it (streamed, no length) the upload is refused and nothing is stored.
    drop(s);
    let s = Server::start(WebDav::new(NoWriter(MemFs::new())));
    assert_eq!(s.req("PUT", "/g", &[], &pattern(1 << 20)).status, 201);
    let mut c = TcpStream::connect(s.addr()).unwrap();
    c.write_all(b"PUT /h HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n")
        .unwrap();
    let mut w = c.try_clone().unwrap();
    let writer = std::thread::spawn(move || {
        let chunk = vec![b'h'; 1 << 20];
        for _ in 0..(BOUND >> 20) + 2 {
            if w.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                .and_then(|()| w.write_all(&chunk))
                .and_then(|()| w.write_all(b"\r\n"))
                .is_err()
            {
                return;
            }
        }
        let _ = w.write_all(b"0\r\n\r\n");
    });
    let line = status_line(&mut c);
    assert!(line.starts_with("HTTP/1.1 413"), "{line}");
    drop(c);
    writer.join().unwrap();
    assert_eq!(s.req("GET", "/h", &[], b"").status, 404);
    assert_eq!(s.req("GET", "/g", &[], b"").body, pattern(1 << 20));
}

#[test]
fn a_slow_upload_holds_only_its_own_file() {
    let s = Server::start(WebDav::new(MemFs::new()));
    s.req("PUT", "/other", &[], b"o");
    s.req("MKCOL", "/dir", &[], b"");
    // An upload that sends half its body and waits.
    let mut up = TcpStream::connect(s.addr()).unwrap();
    up.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    up.write_all(head("PUT", "/dir/slow", s.addr(), &[], 10).as_bytes())
        .unwrap();
    up.write_all(b"01234").unwrap();
    std::thread::sleep(Duration::from_millis(100));
    // Meanwhile the tree answers, its listings and writes included.
    let t = Instant::now();
    assert_eq!(s.req("GET", "/other", &[], b"").status, 200);
    assert_eq!(s.req("PUT", "/other", &[], b"o2").status, 204);
    assert_eq!(
        s.req("PROPFIND", "/", &[("Depth", "infinity")], b"").status,
        207
    );
    assert_eq!(s.req("PUT", "/dir/sibling", &[], b"s").status, 201);
    assert!(t.elapsed() < Duration::from_secs(5));
    // The file is not there until its body is complete.
    assert_eq!(s.req("GET", "/dir/slow", &[], b"").status, 404);
    up.write_all(b"56789").unwrap();
    assert_eq!(read_resp(&mut up).status, 201);
    assert_eq!(s.req("GET", "/dir/slow", &[], b"").body, b"0123456789");
}

#[test]
fn a_lock_taken_during_an_upload_refuses_its_commit() {
    let s = Server::start(WebDav::new(MemFs::new()));
    s.req("PUT", "/f", &[], b"v1");
    let mut up = TcpStream::connect(s.addr()).unwrap();
    up.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    up.write_all(head("PUT", "/f", s.addr(), &[], 4).as_bytes())
        .unwrap();
    up.write_all(b"v").unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let lockinfo = r#"<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>"#;
    assert_eq!(s.req("LOCK", "/f", &[], lockinfo.as_bytes()).status, 200);
    up.write_all(b"two").unwrap();
    assert_eq!(read_resp(&mut up).status, 423);
    assert_eq!(s.req("GET", "/f", &[], b"").body, b"v1");
}

// --- Ranges, quota ---------------------------------------------------------------------------

#[test]
fn multipart_ranges() {
    for dav in [
        WebDav::new(MemFs::new()),
        WebDav::new(LocalFs::new(scratch("ranges")).unwrap()),
    ] {
        let s = Server::start(dav);
        s.req("PUT", "/f.txt", &[], b"0123456789abcdef");
        let r = s.req("GET", "/f.txt", &[("Range", "bytes=0-1, 10-11,-2")], b"");
        assert_eq!(r.status, 206);
        let ct = r.header("content-type").unwrap();
        let boundary = ct.strip_prefix("multipart/byteranges; boundary=").unwrap();
        let t = r.text();
        assert_eq!(t.matches(&format!("--{boundary}\r\n")).count(), 3, "{t}");
        assert!(
            t.contains("Content-Range: bytes 0-1/16\r\n\r\n01\r\n"),
            "{t}"
        );
        assert!(
            t.contains("Content-Range: bytes 10-11/16\r\n\r\nab\r\n"),
            "{t}"
        );
        assert!(
            t.contains("Content-Range: bytes 14-15/16\r\n\r\nef\r\n"),
            "{t}"
        );
        assert!(t.ends_with(&format!("--{boundary}--\r\n")));
        // Overlapping ranges merge into one.
        let r = s.req("GET", "/f.txt", &[("Range", "bytes=0-3,2-5")], b"");
        assert_eq!((r.status, r.body.as_slice()), (206, &b"012345"[..]));
        assert_eq!(r.header("content-range"), Some("bytes 0-5/16"));
    }
}

#[test]
fn quota_properties() {
    let s = Server::start(WebDav::new(MemFs::with_capacity(1000)));
    s.req("PUT", "/f", &[], &[1; 300]);
    let body = r#"<D:propfind xmlns:D="DAV:"><D:prop><D:quota-available-bytes/><D:quota-used-bytes/></D:prop></D:propfind>"#;
    let t = s
        .req("PROPFIND", "/", &[("Depth", "0")], body.as_bytes())
        .text();
    assert!(
        t.contains("<D:quota-available-bytes>700</D:quota-available-bytes>"),
        "{t}"
    );
    assert!(
        t.contains("<D:quota-used-bytes>300</D:quota-used-bytes>"),
        "{t}"
    );
    // Not in allprop.
    assert!(
        !s.req("PROPFIND", "/", &[("Depth", "0")], b"")
            .text()
            .contains("quota")
    );
    let d = scratch("quota");
    let s = Server::start(WebDav::new(LocalFs::new(&d).unwrap()));
    let t = s
        .req("PROPFIND", "/", &[("Depth", "0")], body.as_bytes())
        .text();
    assert!(t.contains("<D:quota-available-bytes>"), "{t}");
    let _ = std::fs::remove_dir_all(&d);
}

// --- Access control --------------------------------------------------------------------------

fn users(u: &str, p: &str) -> bool {
    p == "pw" && matches!(u, "admin" | "ann" | "bob")
}

#[test]
fn acl_with_basic_auth() {
    let dav = WebDav::new(MemFs::new())
        .basic_auth("test", users)
        .default_acl(vec![
            Ace::grant(Principal::User("admin".into()), &[Privilege::All]).protected(),
            Ace::grant(Principal::Authenticated, &[Privilege::Read]),
        ]);
    let s = Server::start(dav);
    let admin = basic("admin", "pw");
    let ann = basic("ann", "pw");
    let bob = basic("bob", "pw");
    // No credentials, wrong ones: 401 with a challenge.
    let r = s.req("PROPFIND", "/", &[("Depth", "0")], b"");
    assert_eq!(r.status, 401);
    assert!(
        r.header("www-authenticate")
            .unwrap()
            .starts_with("Basic realm=\"test\"")
    );
    assert_eq!(
        s.req("GET", "/", &[("Authorization", &basic("ann", "x"))], b"")
            .status,
        401
    );
    // Read for everyone signed in, write for admin only.
    assert_eq!(
        s.req("MKCOL", "/home", &[("Authorization", &admin)], b"")
            .status,
        201
    );
    assert_eq!(
        s.req("MKCOL", "/home/ann", &[("Authorization", &admin)], b"")
            .status,
        201
    );
    let r = s.req("PUT", "/home/ann/x", &[("Authorization", &ann)], b"x");
    assert_eq!(r.status, 403);
    assert!(r.text().contains("<D:need-privileges>"), "{}", r.text());
    assert!(r.text().contains("<D:bind/>"));
    // Admin gives ann her home: the ACL method.
    let acl = r#"<D:acl xmlns:D="DAV:">
  <D:ace><D:principal><D:href>/principals/ann</D:href></D:principal><D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>
  <D:ace><D:principal><D:href>/principals/bob</D:href></D:principal><D:deny><D:privilege><D:read/></D:privilege></D:deny></D:ace>
</D:acl>"#;
    assert_eq!(
        s.req(
            "ACL",
            "/home/ann",
            &[("Authorization", &ann)],
            acl.as_bytes()
        )
        .status,
        403
    );
    assert_eq!(
        s.req(
            "ACL",
            "/home/ann",
            &[("Authorization", &admin)],
            acl.as_bytes()
        )
        .status,
        200
    );
    assert_eq!(
        s.req("PUT", "/home/ann/x", &[("Authorization", &ann)], b"x")
            .status,
        201
    );
    assert_eq!(
        s.req("GET", "/home/ann/x", &[("Authorization", &ann)], b"")
            .status,
        200
    );
    assert_eq!(
        s.req("GET", "/home/ann/x", &[("Authorization", &bob)], b"")
            .status,
        403
    );
    assert_eq!(
        s.req("GET", "/home/ann/x", &[("Authorization", &admin)], b"")
            .status,
        200
    );
    // A listing shows bob what he may not read as 403.
    let t = s
        .req(
            "PROPFIND",
            "/home",
            &[("Depth", "infinity"), ("Authorization", &bob)],
            b"",
        )
        .text();
    assert!(
        t.contains("<D:href>/home/ann/</D:href><D:status>HTTP/1.1 403 Forbidden"),
        "{t}"
    );
    // Ann's view of her privileges, the ACL as she reads it, the owner.
    let props = r#"<D:propfind xmlns:D="DAV:"><D:prop><D:current-user-privilege-set/><D:acl/><D:owner/><D:current-user-principal/><D:inherited-acl-set/></D:prop></D:propfind>"#;
    let t = s
        .req(
            "PROPFIND",
            "/home/ann/x",
            &[("Depth", "0"), ("Authorization", &ann)],
            props.as_bytes(),
        )
        .text();
    assert!(
        t.contains("<D:privilege><D:write-acl/></D:privilege>"),
        "{t}"
    );
    assert!(
        t.contains("<D:owner><D:href>/principals/ann</D:href></D:owner>"),
        "{t}"
    );
    assert!(
        t.contains("<D:current-user-principal><D:href>/principals/ann</D:href>"),
        "{t}"
    );
    assert!(
        t.contains("<D:inherited><D:href>/home/ann/</D:href></D:inherited>"),
        "{t}"
    );
    assert!(
        t.contains("<D:inherited-acl-set><D:href>/home/ann/</D:href></D:inherited-acl-set>"),
        "{t}"
    );
    // Bob may not read the ACL (403 propstat), but sees his own privileges.
    let t = s
        .req(
            "PROPFIND",
            "/home",
            &[("Depth", "0"), ("Authorization", &bob)],
            props.as_bytes(),
        )
        .text();
    assert!(t.contains("<D:acl/></D:prop><D:status>HTTP/1.1 403"), "{t}");
    // Bad ACL requests.
    let bad_priv = r#"<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal><D:grant><D:privilege><D:fly/></D:privilege></D:grant></D:ace></D:acl>"#;
    let r = s.req(
        "ACL",
        "/home",
        &[("Authorization", &admin)],
        bad_priv.as_bytes(),
    );
    assert!(r.text().contains("not-supported-privilege"), "{}", r.text());
    let bad_principal = r#"<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>/nobody/x</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>"#;
    let r = s.req(
        "ACL",
        "/home",
        &[("Authorization", &admin)],
        bad_principal.as_bytes(),
    );
    assert!(r.text().contains("recognized-principal"), "{}", r.text());
}

#[test]
fn owner_privileges() {
    let dav = WebDav::new(MemFs::new())
        .basic_auth("t", users)
        .default_acl(vec![
            Ace::grant(
                Principal::Authenticated,
                &[Privilege::Read, Privilege::Bind],
            ),
            Ace::grant(Principal::Owner, &[Privilege::All]),
        ]);
    let s = Server::start(dav);
    let ann = basic("ann", "pw");
    let bob = basic("bob", "pw");
    assert_eq!(
        s.req("PUT", "/a", &[("Authorization", &ann)], b"1").status,
        201
    );
    assert_eq!(
        s.req("PUT", "/a", &[("Authorization", &ann)], b"2").status,
        204
    );
    assert_eq!(
        s.req("PUT", "/a", &[("Authorization", &bob)], b"3").status,
        403
    );
    // Deleting needs unbind on the root, which only... nobody has.
    assert_eq!(
        s.req("DELETE", "/a", &[("Authorization", &ann)], b"")
            .status,
        403
    );
}

#[test]
fn denied_paths_do_not_reveal_existence() {
    let dav = WebDav::new(MemFs::new())
        .basic_auth("t", users)
        .default_acl(vec![Ace::grant(
            Principal::User("admin".into()),
            &[Privilege::All],
        )]);
    let s = Server::start(dav);
    let admin = basic("admin", "pw");
    let bob = basic("bob", "pw");
    let admin_hdrs = [("Authorization", admin.as_str())];
    let bob_hdrs = [("Authorization", bob.as_str())];
    assert_eq!(s.req("PUT", "/secret", &admin_hdrs, b"x").status, 201);
    assert_eq!(s.req("MKCOL", "/secret-dir", &admin_hdrs, b"").status, 201);
    for (method, existing, missing, body) in [
        ("DELETE", "/secret", "/absent", &b""[..]),
        ("MKCOL", "/secret-dir", "/absent-dir", &b""[..]),
        ("PROPPATCH", "/secret", "/absent", &b""[..]),
        ("ACL", "/secret", "/absent", &b""[..]),
        ("PUT", "/secret", "/absent", &b"x"[..]),
        (
            "LOCK",
            "/secret",
            "/absent",
            b"<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>",
        ),
    ] {
        assert_eq!(
            s.req(method, existing, &bob_hdrs, body).status,
            403,
            "{method} existing"
        );
        assert_eq!(
            s.req(method, missing, &bob_hdrs, body).status,
            403,
            "{method} missing"
        );
    }
    let search = |scope: &str| {
        format!(
            r#"<D:searchrequest xmlns:D="DAV:"><D:basicsearch><D:select><D:allprop/></D:select><D:from><D:scope><D:href>{scope}</D:href><D:depth>0</D:depth></D:scope></D:from></D:basicsearch></D:searchrequest>"#
        )
    };
    for scope in ["/secret", "/absent"] {
        let r = s.req("SEARCH", "/", &bob_hdrs, search(scope).as_bytes());
        assert_eq!(r.status, 207);
        let t = r.text();
        assert!(
            t.contains(&format!("<D:href>{scope}</D:href><D:status>HTTP/1.1 404")),
            "{scope}: {t}"
        );
    }
}

#[test]
fn propfind_does_not_descend_into_unreadable_collections() {
    let dav = WebDav::new(MemFs::new())
        .basic_auth("t", users)
        .default_acl(vec![
            Ace::grant(Principal::User("admin".into()), &[Privilege::All]),
            Ace::grant(Principal::Authenticated, &[Privilege::Read]),
        ]);
    let s = Server::start(dav.clone());
    let admin = basic("admin", "pw");
    let bob = basic("bob", "pw");
    let admin_hdrs = [("Authorization", admin.as_str())];
    assert_eq!(s.req("MKCOL", "/secret", &admin_hdrs, b"").status, 201);
    assert_eq!(
        s.req("PUT", "/secret/inside", &admin_hdrs, b"x").status,
        201
    );
    dav.set_acl(
        "/secret",
        vec![
            Ace::grant(Principal::User("admin".into()), &[Privilege::All]),
            Ace::deny(Principal::User("bob".into()), &[Privilege::Read]),
        ],
    )
    .unwrap();
    let t = s
        .req(
            "PROPFIND",
            "/",
            &[("Depth", "infinity"), ("Authorization", bob.as_str())],
            b"",
        )
        .text();
    assert!(t.contains("/secret/"), "{t}");
    assert!(!t.contains("/secret/inside"), "{t}");
}

#[test]
fn acl_protected_aces_keep_order_and_respect_locks() {
    let dav = WebDav::new(MemFs::new())
        .basic_auth("t", users)
        .default_acl(vec![Ace::grant(
            Principal::Authenticated,
            &[Privilege::All],
        )]);
    let s = Server::start(dav.clone());
    let admin = basic("admin", "pw");
    let bob = basic("bob", "pw");
    let admin_hdrs = [("Authorization", admin.as_str())];
    let bob_hdrs = [("Authorization", bob.as_str())];
    assert_eq!(s.req("PUT", "/f", &admin_hdrs, b"x").status, 201);
    dav.set_acl(
        "/f",
        vec![Ace::deny(Principal::User("bob".into()), &[Privilege::Read]).protected()],
    )
    .unwrap();
    // A new grant ahead of the protected deny would otherwise win the first-match scan.
    let reordered = r#"<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>/principals/bob</D:href></D:principal><D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace><D:ace><D:principal><D:href>/principals/bob</D:href></D:principal><D:deny><D:privilege><D:read/></D:privilege></D:deny><D:protected/></D:ace></D:acl>"#;
    let r = s.req("ACL", "/f", &bob_hdrs, reordered.as_bytes());
    assert_eq!(r.status, 403);
    assert!(
        r.text().contains("no-protected-ace-conflict"),
        "{}",
        r.text()
    );
    assert_eq!(s.req("GET", "/f", &bob_hdrs, b"").status, 403);

    // ACL is a write to the resource and needs the write-lock token.
    assert_eq!(s.req("PUT", "/locked", &admin_hdrs, b"x").status, 201);
    let lockinfo = r#"<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>"#;
    let r = s.req("LOCK", "/locked", &admin_hdrs, lockinfo.as_bytes());
    assert_eq!(r.status, 200);
    let acl = r#"<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>"#;
    assert_eq!(
        s.req("ACL", "/locked", &bob_hdrs, acl.as_bytes()).status,
        423
    );
}

#[test]
fn recursive_delete_and_move_require_unbind_on_the_collection() {
    let dav = WebDav::new(MemFs::new())
        .basic_auth("t", users)
        .default_acl(vec![Ace::grant(
            Principal::Authenticated,
            &[Privilege::All],
        )]);
    let s = Server::start(dav.clone());
    let admin = basic("admin", "pw");
    let bob = basic("bob", "pw");
    let admin_hdrs = [("Authorization", admin.as_str())];
    let bob_hdrs = [("Authorization", bob.as_str())];
    assert_eq!(s.req("MKCOL", "/col", &admin_hdrs, b"").status, 201);
    assert_eq!(s.req("PUT", "/col/file", &admin_hdrs, b"x").status, 201);
    dav.set_acl(
        "/col",
        vec![Ace::deny(
            Principal::User("bob".into()),
            &[Privilege::Unbind],
        )],
    )
    .unwrap();
    assert_eq!(s.req("DELETE", "/col", &bob_hdrs, b"").status, 403);
    let dest = format!("http://{}/moved", s.addr());
    let move_hdrs = [
        ("Authorization", bob.as_str()),
        ("Destination", dest.as_str()),
    ];
    assert_eq!(s.req("MOVE", "/col", &move_hdrs, b"").status, 403);
    assert_eq!(s.req("GET", "/col/file", &admin_hdrs, b"").text(), "x");
}

#[test]
fn hidden_search_scope_and_search_work_are_bounded() {
    let fs = MemFs::new();
    let git = DavPath::parse("/.git", "").unwrap();
    let secret = DavPath::parse("/.git/config", "").unwrap();
    fs.create_dir(&git).unwrap();
    fs.write(&secret, b"secret token").unwrap();
    let s = Server::start(WebDav::new(fs).hide(|n| n == ".git"));
    let q = r#"<D:searchrequest xmlns:D="DAV:"><D:basicsearch><D:select><D:allprop/></D:select><D:from><D:scope><D:href>/.git/config</D:href><D:depth>0</D:depth></D:scope></D:from><D:where><D:contains>secret</D:contains></D:where></D:basicsearch></D:searchrequest>"#;
    let r = s.req("SEARCH", "/", &[], q.as_bytes());
    assert_eq!(r.status, 207);
    let t = r.text();
    assert!(!t.contains("secret token"), "{t}");
    assert!(
        t.contains("<D:href>/.git/config</D:href><D:status>HTTP/1.1 404"),
        "{t}"
    );

    let s = Server::start(WebDav::new(MemFs::new()).max_propfind_responses(2));
    for f in ["/a", "/b", "/c"] {
        assert_eq!(s.req("PUT", f, &[], b"x").status, 201);
    }
    let q = r#"<D:searchrequest xmlns:D="DAV:"><D:basicsearch><D:select><D:allprop/></D:select><D:from><D:scope><D:href>/</D:href><D:depth>infinity</D:depth></D:scope></D:from></D:basicsearch></D:searchrequest>"#;
    let r = s.req("SEARCH", "/", &[], q.as_bytes());
    assert_eq!(r.status, 207);
    let t = r.text();
    assert!(t.contains("507 Insufficient Storage"), "{t}");
    assert!(t.matches("<D:response>").count() <= 3, "{t}");
}

/// The PROPPATCH operation count is bounded per request (X-ef7d550f58): one operation
/// over the bound is refused before any property work, the bound itself is served, and
/// more sets than the resource holds are refused atomically with the store lock held.
#[test]
fn proppatch_operation_count_is_bounded() {
    let s = Server::start(WebDav::new(MemFs::new()));
    assert_eq!(s.req("PUT", "/f", &[], b"x").status, 201);
    let removes = |n: usize| {
        let mut body = String::from(r#"<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:z">"#);
        for i in 0..n {
            body.push_str(&format!("<D:remove><D:prop><Z:a{i}/></D:prop></D:remove>"));
        }
        body.push_str("</D:propertyupdate>");
        body
    };
    let sets = |n: usize| {
        let mut body = String::from(r#"<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:z">"#);
        for i in 0..n {
            body.push_str(&format!(
                "<D:set><D:prop><Z:s{i}>v</Z:s{i}></D:prop></D:set>"
            ));
        }
        body.push_str("</D:propertyupdate>");
        body
    };
    // One operation over the request bound is refused before any property work.
    assert_eq!(
        s.req("PROPPATCH", "/f", &[], removes(1025).as_bytes())
            .status,
        400
    );
    // The bound itself is served (removes of absent names are no-ops).
    assert_eq!(
        s.req("PROPPATCH", "/f", &[], removes(1024).as_bytes())
            .status,
        207
    );
    // More sets than the resource holds fail atomically: 507, nothing stored.
    assert_eq!(
        s.req("PROPPATCH", "/f", &[], sets(129).as_bytes()).status,
        507
    );
    let pf = r#"<D:propfind xmlns:D="DAV:" xmlns:Z="urn:z"><D:prop><Z:s0/></D:prop></D:propfind>"#;
    let t = s
        .req("PROPFIND", "/f", &[("Depth", "0")], pf.as_bytes())
        .text();
    assert!(t.contains("404 Not Found"), "{t}");
    // Within-cap sets still succeed and are stored.
    assert_eq!(
        s.req("PROPPATCH", "/f", &[], sets(128).as_bytes()).status,
        207
    );
    let t = s
        .req("PROPFIND", "/f", &[("Depth", "0")], pf.as_bytes())
        .text();
    assert!(t.contains("<s0 xmlns=\"urn:z\">v</s0>"), "{t}");
}

// --- SEARCH ----------------------------------------------------------------------------------

#[test]
fn search() {
    let s = Server::start(WebDav::new(MemFs::new()));
    s.req("MKCOL", "/docs", &[], b"");
    s.req("PUT", "/docs/a.txt", &[], b"small");
    s.req(
        "PUT",
        "/docs/b.txt",
        &[],
        b"a much longer file with a Needle",
    );
    s.req("PUT", "/docs/c.html", &[], b"<p>medium size</p>");
    s.req("PUT", "/top.txt", &[], b"outside the scope, long enough");
    let pp = r#"<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:z"><D:set><D:prop><Z:tag>Draft</Z:tag></D:prop></D:set></D:propertyupdate>"#;
    s.req("PROPPATCH", "/docs/c.html", &[], pp.as_bytes());
    let q = |cond: &str, extra: &str| {
        format!(
            r#"<D:searchrequest xmlns:D="DAV:" xmlns:Z="urn:z"><D:basicsearch>
<D:select><D:prop><D:getcontentlength/><Z:tag/></D:prop></D:select>
<D:from><D:scope><D:href>/docs/</D:href><D:depth>infinity</D:depth></D:scope></D:from>
<D:where>{cond}</D:where>{extra}</D:basicsearch></D:searchrequest>"#
        )
    };
    let hrefs = |t: &str| -> Vec<String> {
        t.split("<D:href>")
            .skip(1)
            .map(|x| x.split("</D:href>").next().unwrap().to_owned())
            .collect()
    };
    let r = s.req(
        "SEARCH",
        "/",
        &[("Content-Type", "text/xml")],
        q(
            "<D:gt><D:prop><D:getcontentlength/></D:prop><D:literal>10</D:literal></D:gt>",
            "<D:orderby><D:order><D:prop><D:getcontentlength/></D:prop><D:descending/></D:order></D:orderby>",
        )
        .as_bytes(),
    );
    assert_eq!(r.status, 207);
    assert_eq!(
        hrefs(&r.text()),
        ["/docs/b.txt", "/docs/c.html"],
        "{}",
        r.text()
    );
    let t = s
        .req("SEARCH", "/", &[], q("<D:like caseless=\"yes\"><D:prop><Z:tag/></D:prop><D:literal>dra%</D:literal></D:like>", "").as_bytes())
        .text();
    assert_eq!(hrefs(&t), ["/docs/c.html"]);
    assert!(t.contains("<tag xmlns=\"urn:z\">Draft</tag>"), "{t}");
    let t = s
        .req(
            "SEARCH",
            "/",
            &[],
            q("<D:contains>needle</D:contains>", "").as_bytes(),
        )
        .text();
    assert_eq!(hrefs(&t), ["/docs/b.txt"]);
    let t = s
        .req(
            "SEARCH",
            "/",
            &[],
            q(
                "<D:not><D:is-collection/></D:not>",
                "<D:limit><D:nresults>2</D:nresults></D:limit>",
            )
            .as_bytes(),
        )
        .text();
    assert_eq!(hrefs(&t).len(), 2);
    assert_eq!(s.req("SEARCH", "/", &[], b"<x/>").status, 422);
    assert_eq!(s.req("SEARCH", "/", &[], b"<broken").status, 400);
    let t = s.req("OPTIONS", "/", &[], b"");
    assert_eq!(t.header("dasl"), Some("<DAV:basicsearch>"));
}

// --- Versioning ------------------------------------------------------------------------------

/// X-1ebcf60a52: a CHECKIN comment past the bound is refused with 507; one at the
/// bound is kept.
#[test]
fn checkin_comment_is_bounded() {
    let s = Server::start(WebDav::new(MemFs::new()));
    assert_eq!(s.req("PUT", "/f.txt", &[], b"one").status, 201);
    assert_eq!(s.req("VERSION-CONTROL", "/f.txt", &[], b"").status, 200);
    assert_eq!(s.req("CHECKOUT", "/f.txt", &[], b"").status, 200);
    let comment = |n: usize| {
        format!(
            r#"<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><D:comment>{}</D:comment></D:prop></D:set></D:propertyupdate>"#,
            "x".repeat(n)
        )
    };
    assert_eq!(
        s.req("PROPPATCH", "/f.txt", &[], comment(4097).as_bytes())
            .status,
        207
    );
    assert_eq!(s.req("CHECKIN", "/f.txt", &[], b"").status, 507);
    assert_eq!(
        s.req("PROPPATCH", "/f.txt", &[], comment(4096).as_bytes())
            .status,
        207
    );
    assert_eq!(s.req("CHECKIN", "/f.txt", &[], b"").status, 201);
}

#[test]
fn versioning() {
    let s = Server::start(WebDav::new(MemFs::new()));
    s.req("PUT", "/f.txt", &[], b"one");
    assert_eq!(s.req("CHECKOUT", "/f.txt", &[], b"").status, 409);
    assert_eq!(s.req("VERSION-CONTROL", "/f.txt", &[], b"").status, 200);
    assert_eq!(s.req("VERSION-CONTROL", "/f.txt", &[], b"").status, 200);
    // A PUT to the checked-in file makes version 2 (auto-versioning).
    assert_eq!(s.req("PUT", "/f.txt", &[], b"two").status, 204);
    // Checkout, write, comment, checkin: version 3.
    assert_eq!(s.req("CHECKOUT", "/f.txt", &[], b"").status, 200);
    assert_eq!(s.req("CHECKOUT", "/f.txt", &[], b"").status, 409);
    assert_eq!(s.req("PUT", "/f.txt", &[], b"three-draft").status, 204);
    assert_eq!(s.req("PUT", "/f.txt", &[], b"three").status, 204);
    let pp = r#"<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><D:comment>third</D:comment></D:prop></D:set></D:propertyupdate>"#;
    s.req("PROPPATCH", "/f.txt", &[], pp.as_bytes());
    let r = s.req("CHECKIN", "/f.txt", &[], b"");
    assert_eq!(r.status, 201);
    assert_eq!(r.header("location"), Some("/.webdav/history/1/3"));
    assert_eq!(s.req("CHECKIN", "/f.txt", &[], b"").status, 409);
    // Each version reads back.
    for (n, body) in [(1, "one"), (2, "two"), (3, "three")] {
        let r = s.req("GET", &format!("/f.txt?version={n}"), &[], b"");
        assert_eq!((r.status, r.text().as_str()), (200, body));
    }
    assert_eq!(s.req("GET", "/f.txt?version=9", &[], b"").status, 404);
    // Versions cannot change.
    assert_eq!(s.req("PUT", "/f.txt?version=1", &[], b"x").status, 405);
    assert_eq!(s.req("DELETE", "/f.txt?version=1", &[], b"").status, 405);
    // The tree of versions.
    let report = r#"<D:version-tree xmlns:D="DAV:"><D:prop><D:version-name/><D:comment/><D:getcontentlength/><D:successor-set/></D:prop></D:version-tree>"#;
    let r = s.req("REPORT", "/f.txt", &[], report.as_bytes());
    assert_eq!(r.status, 207);
    let t = r.text();
    assert_eq!(t.matches("<D:response>").count(), 3, "{t}");
    assert!(t.contains("<D:href>/.webdav/history/1/3</D:href>"), "{t}");
    assert!(t.contains("<D:comment>third</D:comment>"), "{t}");
    assert!(
        t.contains("<D:successor-set><D:href>/.webdav/history/1/2</D:href>"),
        "{t}"
    );
    // The file's version properties.
    let props = r#"<D:propfind xmlns:D="DAV:"><D:prop><D:checked-in/><D:checked-out/><D:supported-report-set/></D:prop></D:propfind>"#;
    let t = s
        .req("PROPFIND", "/f.txt", &[("Depth", "0")], props.as_bytes())
        .text();
    assert!(
        t.contains("<D:checked-in><D:href>/.webdav/history/1/3</D:href></D:checked-in>"),
        "{t}"
    );
    assert!(t.contains("<D:version-tree/>"), "{t}");
    let t = s
        .req("PROPFIND", "/f.txt?version=1", &[("Depth", "0")], b"")
        .text();
    assert!(t.contains("<D:version-name>1</D:version-name>"), "{t}");
    // Uncheckout puts the checked-out version back.
    s.req("CHECKOUT", "/f.txt", &[], b"");
    s.req("PUT", "/f.txt", &[], b"scrap");
    assert_eq!(s.req("UNCHECKOUT", "/f.txt", &[], b"").status, 200);
    assert_eq!(s.req("GET", "/f.txt", &[], b"").text(), "three");
    // History follows a MOVE.
    let dest = format!("http://{}/g.txt", s.addr());
    s.req("MOVE", "/f.txt", &[("Destination", &dest)], b"");
    assert_eq!(s.req("GET", "/g.txt?version=1", &[], b"").text(), "one");
    // A plain collection answers no version tree.
    s.req("MKCOL", "/c", &[], b"");
    assert_eq!(s.req("REPORT", "/c", &[], report.as_bytes()).status, 403);
}

#[test]
fn versioning_without_auto_version() {
    let s = Server::start(WebDav::new(MemFs::new()).auto_version(false));
    s.req("PUT", "/f", &[], b"one");
    s.req("VERSION-CONTROL", "/f", &[], b"");
    let r = s.req("PUT", "/f", &[], b"two");
    assert_eq!(r.status, 409);
    assert!(
        r.text()
            .contains("cannot-modify-version-controlled-content")
    );
    s.req("CHECKOUT", "/f", &[], b"");
    assert_eq!(s.req("PUT", "/f", &[], b"two").status, 204);
}

// --- Persistence -----------------------------------------------------------------------------

#[test]
fn state_outlives_the_server() {
    let d = scratch("persist");
    let root = d.join("root");
    let state = d.join("state");
    std::fs::create_dir_all(&root).unwrap();
    let make = || {
        WebDav::new(LocalFs::new(&root).unwrap())
            .basic_auth("t", users)
            .persist(&state)
            .unwrap()
    };
    let admin = basic("admin", "pw");
    let token;
    {
        let s = Server::start(make());
        s.req("PUT", "/f", &[("Authorization", &admin)], b"v1");
        let pp = r#"<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:z"><D:set><D:prop><Z:k>val</Z:k></D:prop></D:set></D:propertyupdate>"#;
        s.req("PROPPATCH", "/f", &[], pp.as_bytes());
        s.req("VERSION-CONTROL", "/f", &[], b"");
        s.req("PUT", "/f", &[], b"v2");
        let lockinfo = r#"<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>"#;
        let r = s.req(
            "LOCK",
            "/f",
            &[("Timeout", "Second-3600")],
            lockinfo.as_bytes(),
        );
        token = r.header("lock-token").unwrap().to_owned();
        let acl = r#"<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal><D:deny><D:privilege><D:write-properties/></D:privilege></D:deny></D:ace></D:acl>"#;
        let iff = format!("({token})");
        assert_eq!(
            s.req("ACL", "/f", &[("If", &iff)], acl.as_bytes()).status,
            200
        );
    }
    let s = Server::start(make());
    let props = r#"<D:propfind xmlns:D="DAV:" xmlns:Z="urn:z"><D:prop><Z:k/><D:lockdiscovery/><D:owner/><D:checked-in/></D:prop></D:propfind>"#;
    let t = s
        .req("PROPFIND", "/f", &[("Depth", "0")], props.as_bytes())
        .text();
    assert!(t.contains("<k xmlns=\"urn:z\">val</k>"), "{t}");
    assert!(t.contains(token.trim_matches(['<', '>'])), "{t}");
    assert!(
        t.contains("<D:owner><D:href>/principals/admin</D:href>"),
        "{t}"
    );
    assert!(t.contains("/.webdav/history/1/2"), "{t}");
    assert_eq!(s.req("GET", "/f?version=1", &[], b"").text(), "v1");
    // The lock still holds, and so does the ACL.
    assert_eq!(s.req("PUT", "/f", &[], b"v3").status, 423);
    let pp = r#"<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:z"><D:set><D:prop><Z:k>x</Z:k></D:prop></D:set></D:propertyupdate>"#;
    let iff = format!("({token})");
    let r = s.req(
        "PROPPATCH",
        "/f",
        &[("If", &iff), ("Authorization", &admin)],
        pp.as_bytes(),
    );
    assert_eq!(r.status, 403);
    drop(s);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn copy_does_not_disclose_members_the_requester_cannot_read() {
    // bob may read and bind everywhere, but not /pub/secret: a Depth infinity COPY of /pub
    // must not copy it to where he can read it.
    let dav = WebDav::new(MemFs::new())
        .basic_auth("test", users)
        .default_acl(vec![
            Ace::grant(Principal::User("admin".into()), &[Privilege::All]).protected(),
            Ace::grant(Principal::Authenticated, &[Privilege::All]),
        ]);
    let s = Server::start(dav);
    let admin = basic("admin", "pw");
    let bob = basic("bob", "pw");
    let a = [("Authorization", admin.as_str())];
    assert_eq!(s.req("MKCOL", "/pub", &a, b"").status, 201);
    assert_eq!(s.req("PUT", "/pub/open", &a, b"o").status, 201);
    assert_eq!(s.req("PUT", "/pub/secret", &a, b"s").status, 201);
    let deny = r#"<D:acl xmlns:D="DAV:">
  <D:ace><D:principal><D:href>/principals/bob</D:href></D:principal><D:deny><D:privilege><D:read/></D:privilege></D:deny></D:ace>
</D:acl>"#;
    assert_eq!(s.req("ACL", "/pub/secret", &a, deny.as_bytes()).status, 200);
    let b = [("Authorization", bob.as_str())];
    assert_eq!(s.req("GET", "/pub/secret", &b, b"").status, 403);
    let r = s.req(
        "COPY",
        "/pub",
        &[
            ("Authorization", bob.as_str()),
            ("Destination", "/mine"),
            ("Depth", "infinity"),
        ],
        b"",
    );
    assert_eq!(r.status, 207, "{}", r.text());
    assert!(r.text().contains("/mine/secret"), "{}", r.text());
    assert_eq!(s.req("GET", "/mine/open", &b, b"").text(), "o");
    assert_eq!(s.req("GET", "/mine/secret", &b, b"").status, 404);
    // A MOVE needs no read privilege on the members: admin's move of the tree is whole.
    let r = s.req(
        "MOVE",
        "/pub",
        &[("Authorization", admin.as_str()), ("Destination", "/moved")],
        b"",
    );
    assert_eq!(r.status, 201, "{}", r.text());
    assert_eq!(s.req("GET", "/moved/secret", &a, b"").text(), "s");
}

#[test]
fn version_selected_get_serves_active_content_with_safe_headers() {
    let s = Server::start(WebDav::new(MemFs::new()));
    let html_v1 = b"<html><body><script>alert(1)</script></body></html>";
    let html_v2 = b"<html><body>v2</body></html>";
    let svg_v1 = b"<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(1)\"/>";

    assert_eq!(s.req("PUT", "/x.html", &[], html_v1).status, 201);
    assert_eq!(s.req("VERSION-CONTROL", "/x.html", &[], b"").status, 200);
    assert_eq!(s.req("PUT", "/x.html", &[], html_v2).status, 204);

    assert_eq!(s.req("PUT", "/pic.svg", &[], svg_v1).status, 201);
    assert_eq!(s.req("VERSION-CONTROL", "/pic.svg", &[], b"").status, 200);

    // Label version 1 of /x.html so we also exercise Label-selected version GET.
    let label_body =
        r#"<D:label xmlns:D="DAV:"><D:add><D:label-name>v1</D:label-name></D:add></D:label>"#;
    assert_eq!(
        s.req("LABEL", "/x.html?version=1", &[], label_body.as_bytes())
            .status,
        200
    );

    let assert_safe = |r: &Resp, expected_status: u16, ctx: &str| {
        assert_eq!(r.status, expected_status, "{ctx}");
        assert_eq!(
            r.header("x-content-type-options"),
            Some("nosniff"),
            "{ctx}: missing nosniff"
        );
        assert_eq!(
            r.header("content-disposition"),
            Some("attachment"),
            "{ctx}: active content must not be served inline"
        );
        assert_eq!(
            r.header("content-security-policy"),
            Some("sandbox"),
            "{ctx}: missing sandbox CSP"
        );
    };

    // Plain GET, ?version=1, ?version=2, Label-selected GET, direct version URL, and Range GET.
    let r = s.req("GET", "/x.html", &[], b"");
    assert_safe(&r, 200, "plain GET /x.html");
    assert_eq!(r.body, html_v2);

    let r = s.req("GET", "/x.html?version=1", &[], b"");
    assert_safe(&r, 200, "version GET /x.html?version=1");
    assert_eq!(r.body, html_v1);

    let r = s.req("GET", "/x.html?version=2", &[], b"");
    assert_safe(&r, 200, "version GET /x.html?version=2");
    assert_eq!(r.body, html_v2);

    let r = s.req("GET", "/x.html", &[("Label", "v1")], b"");
    assert_safe(&r, 200, "label GET /x.html");
    assert_eq!(r.body, html_v1);

    let r = s.req("GET", "/.webdav/history/1/1", &[], b"");
    assert_safe(&r, 200, "history GET /.webdav/history/1/1");
    assert_eq!(r.body, html_v1);

    let r = s.req("GET", "/x.html?version=1", &[("Range", "bytes=0-11")], b"");
    assert_safe(&r, 206, "single-range GET /x.html?version=1");
    assert_eq!(r.body, &html_v1[..12]);

    let r = s.req(
        "GET",
        "/x.html?version=1",
        &[("Range", "bytes=0-5, 10-15")],
        b"",
    );
    assert_safe(&r, 206, "multi-range GET /x.html?version=1");

    let r = s.req("GET", "/pic.svg?version=1", &[], b"");
    assert_safe(&r, 200, "version GET /pic.svg?version=1");
    assert_eq!(r.body, svg_v1);
}

#[test]
fn lock_refresh_rechecks_write_acl() {
    let dav = WebDav::new(MemFs::new())
        .basic_auth("test", users)
        .default_acl(vec![
            Ace::grant(Principal::User("admin".into()), &[Privilege::All]).protected(),
            Ace::grant(
                Principal::User("ann".into()),
                &[Privilege::Read, Privilege::WriteContent, Privilege::Bind],
            ),
        ]);
    let s = Server::start(dav.clone());
    let ann = basic("ann", "pw");
    assert_eq!(
        s.req("PUT", "/doc", &[("Authorization", &ann)], b"v1")
            .status,
        201
    );
    let lock_body = br#"<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>"#;
    let r = s.req(
        "LOCK",
        "/doc",
        &[("Authorization", &ann), ("Timeout", "Second-60")],
        lock_body,
    );
    assert_eq!(r.status, 200, "{}", r.text());
    let token = r.header("lock-token").unwrap().to_owned();

    // Revoke ann's write privilege on /doc; lock refresh must now be rejected.
    dav.set_acl(
        "/doc",
        vec![Ace::deny(
            Principal::User("ann".into()),
            &[Privilege::WriteContent],
        )],
    )
    .unwrap();
    let if_hdr = format!("({token})");
    let r = s.req(
        "LOCK",
        "/doc",
        &[
            ("Authorization", &ann),
            ("If", &if_hdr),
            ("Timeout", "Second-3600"),
        ],
        b"",
    );
    assert_eq!(r.status, 403, "{}", r.text());
}

#[test]
fn root_acl_preserves_protected_default_aces() {
    let dav = WebDav::new(MemFs::new())
        .basic_auth("test", users)
        .default_acl(vec![
            Ace::deny(Principal::User("bob".into()), &[Privilege::Read]).protected(),
            Ace::grant(Principal::User("bob".into()), &[Privilege::WriteAcl]),
            Ace::grant(Principal::User("admin".into()), &[Privilege::All]),
        ]);
    let s = Server::start(dav);
    let admin = basic("admin", "pw");
    let bob = basic("bob", "pw");
    assert_eq!(
        s.req("PUT", "/secret", &[("Authorization", &admin)], b"top")
            .status,
        201
    );
    assert_eq!(
        s.req("GET", "/secret", &[("Authorization", &bob)], b"")
            .status,
        403
    );

    // bob attempts to replace /'s ACL omitting the protected deny ACE from default_acl.
    let acl = br#"<D:acl xmlns:D="DAV:">
  <D:ace><D:principal><D:href>/principals/bob</D:href></D:principal><D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>
</D:acl>"#;
    let r = s.req("ACL", "/", &[("Authorization", &bob)], acl);
    assert_eq!(r.status, 403, "{}", r.text());
    assert!(
        r.text().contains("no-protected-ace-conflict"),
        "{}",
        r.text()
    );
    assert_eq!(
        s.req("GET", "/secret", &[("Authorization", &bob)], b"")
            .status,
        403
    );
}

#[test]
fn basic_auth_failed_attempts_are_rate_limited() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let checks = std::sync::Arc::new(AtomicUsize::new(0));
    let seen = checks.clone();
    let dav = WebDav::new(MemFs::new())
        .basic_auth("test", move |u, p| {
            seen.fetch_add(1, Ordering::Relaxed);
            u == "ann" && p == "secret"
        })
        .max_auth_failures(3);
    let s = Server::start(dav);
    let bad = basic("ann", "wrong");
    let good = basic("ann", "secret");
    for _ in 0..3 {
        let r = s.req("GET", "/", &[("Authorization", &bad)], b"");
        assert_eq!(r.status, 401);
    }
    assert_eq!(checks.load(Ordering::Relaxed), 3);
    // Next attempt is locked out with 429 + Retry-After before calling the credential check.
    let r = s.req("GET", "/", &[("Authorization", &good)], b"");
    assert_eq!(r.status, 429, "{}", r.text());
    assert!(r.header("retry-after").is_some());
    assert_eq!(checks.load(Ordering::Relaxed), 3);

    // max_auth_failures(0) disables the lockout.
    let dav_off = WebDav::new(MemFs::new())
        .basic_auth("test", |u, p| u == "ann" && p == "secret")
        .max_auth_failures(0);
    let s_off = Server::start(dav_off);
    for _ in 0..5 {
        assert_eq!(
            s_off
                .req("GET", "/", &[("Authorization", &bad)], b"")
                .status,
            401
        );
    }
    assert_eq!(
        s_off
            .req("GET", "/", &[("Authorization", &good)], b"")
            .status,
        200
    );
}

#[test]
fn get_collection_listing_respects_max_responses() {
    let s = Server::start(WebDav::new(MemFs::new()).max_propfind_responses(3));
    assert_eq!(s.req("MKCOL", "/dir", &[], b"").status, 201);
    for i in 1..=5 {
        assert_eq!(
            s.req("PUT", &format!("/dir/f{i}.txt"), &[], b"x").status,
            201
        );
    }
    let r = s.req("GET", "/dir/", &[], b"");
    assert_eq!(r.status, 200);
    let html = r.text();
    assert!(html.contains("f1.txt"), "{html}");
    assert!(html.contains("f3.txt"), "{html}");
    assert!(!html.contains("f4.txt"), "{html}");
    assert!(!html.contains("f5.txt"), "{html}");
    assert!(
        html.contains("Only the first 3 entries are listed."),
        "{html}"
    );
}
