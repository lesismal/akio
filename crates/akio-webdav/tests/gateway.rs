//! The options a gateway's WebDAV handler needs (ADR-232, akit A333): a bounded pool with a
//! wait, read-only serving, hidden names, no listings, bounds on XML bodies, PROPFIND answers
//! and locks, locks that belong to their user, RFC 4918 alone, the PUT hook, state shared
//! between servers, and a lock system of the caller's.
#![allow(missing_docs)]

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use akio::{Backend, Config, Engine, Listener, UringConfig};
use akio_http::serve;
use akio_pool::{Pool, PoolConfig};
use akio_webdav::{
    Content, DavPath, FileSystem, Lock, LockError, LockSystem, MemFs, MemLocks, Metadata, NewLock,
    WebDav,
};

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
    // A peer that answers before reading all of the body may close first.
    let _ = s.write_all(body);
    let mut all = Vec::new();
    let _ = s.read_to_end(&mut all);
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

const LOCKINFO: &str = r#"<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>"#;

fn lock_token(r: &Resp) -> String {
    r.header("lock-token")
        .unwrap()
        .trim_matches(|c| c == '<' || c == '>')
        .to_owned()
}

/// A user named by the `x-user` field, as a middleware in front would.
fn by_field(dav: WebDav) -> WebDav {
    dav.principal(|ctx| ctx.req().headers.get("x-user").map(str::to_owned))
}

#[test]
fn read_only() {
    let fs = MemFs::new();
    fs.write(&DavPath::parse("/f", "").unwrap(), b"hi").unwrap();
    let srv = Server::start(WebDav::new(fs).read_only(true));
    let o = srv.req("OPTIONS", "/", &[], b"");
    assert_eq!(o.status, 200);
    assert_eq!(o.header("dav"), Some("1"));
    assert_eq!(srv.req("GET", "/f", &[], b"").text(), "hi");
    assert_eq!(srv.req("PROPFIND", "/", &[("depth", "1")], b"").status, 207);
    for m in [
        "PUT",
        "DELETE",
        "MKCOL",
        "LOCK",
        "UNLOCK",
        "PROPPATCH",
        "MOVE",
        "ACL",
    ] {
        let r = srv.req(m, "/f", &[], b"x");
        assert_eq!(r.status, 405, "{m}");
        assert_eq!(r.header("allow"), Some("OPTIONS, GET, HEAD, PROPFIND"));
    }
    assert_eq!(srv.req("GET", "/f", &[], b"").text(), "hi");
}

#[test]
fn hidden_names() {
    let fs = MemFs::new();
    let p = |s: &str| DavPath::parse(s, "").unwrap();
    fs.create_dir(&p("/.git")).unwrap();
    fs.write(&p("/.git/config"), b"x").unwrap();
    fs.write(&p("/a"), b"a").unwrap();
    fs.write(&p("/.env"), b"e").unwrap();
    let srv = Server::start(WebDav::new(fs).hide(|n| n.starts_with('.')));
    assert_eq!(srv.req("GET", "/.env", &[], b"").status, 404);
    assert_eq!(srv.req("GET", "/.git/config", &[], b"").status, 404);
    assert_eq!(srv.req("PUT", "/.new", &[], b"x").status, 404);
    let list = srv.req("PROPFIND", "/", &[("depth", "1")], b"").text();
    assert!(list.contains("<D:href>/a</D:href>"), "{list}");
    assert!(!list.contains(".git") && !list.contains(".env"), "{list}");
    assert!(!srv.req("GET", "/", &[], b"").text().contains(".env"));
    let addr = srv.addr();
    let dest = format!("http://{addr}/.copy");
    let r = srv.req("COPY", "/a", &[("destination", &dest)], b"");
    assert_eq!(r.status, 403);
}

#[test]
fn no_listing() {
    let srv = Server::start(WebDav::new(MemFs::new()).listing(false));
    assert_eq!(srv.req("MKCOL", "/d", &[], b"").status, 201);
    assert_eq!(srv.req("GET", "/d/", &[], b"").status, 403);
    assert_eq!(
        srv.req("PROPFIND", "/d/", &[("depth", "1")], b"").status,
        207
    );
}

#[test]
fn bounded_xml_and_propfind() {
    let fs = MemFs::new();
    for i in 0..10 {
        fs.write(&DavPath::parse(&format!("/f{i}"), "").unwrap(), b"x")
            .unwrap();
    }
    let srv = Server::start(WebDav::new(fs).max_xml_bytes(200).max_propfind_responses(4));
    let big = format!(
        "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:getetag/></D:prop>{}</D:propfind>",
        " ".repeat(300)
    );
    assert_eq!(
        srv.req("PROPFIND", "/", &[("depth", "1")], big.as_bytes())
            .status,
        413
    );
    let small = "<D:propfind xmlns:D=\"DAV:\"><D:allprop/></D:propfind>";
    let r = srv.req("PROPFIND", "/", &[("depth", "1")], small.as_bytes());
    assert_eq!(r.status, 207);
    let t = r.text();
    assert_eq!(t.matches("<D:response>").count(), 5, "{t}");
    assert!(t.contains("507 Insufficient Storage"), "{t}");
    // A body within the bound and none at all are served; a PUT is not an XML body.
    assert_eq!(
        srv.req("PROPFIND", "/f1", &[("depth", "0")], b"").status,
        207
    );
    assert_eq!(srv.req("PUT", "/big", &[], &[b'x'; 500]).status, 201);
    let l = srv.req("LOCK", "/f2", &[], LOCKINFO.as_bytes());
    assert_eq!(l.status, 200);
}

#[test]
fn bounded_locks() {
    let locks = Arc::new(MemLocks::new(2));
    let dav = WebDav::new(MemFs::new()).mem_locks(locks.clone());
    let srv = Server::start(dav);
    for f in ["/a", "/b"] {
        assert_eq!(srv.req("LOCK", f, &[], LOCKINFO.as_bytes()).status, 201);
    }
    let r = srv.req("LOCK", "/c", &[], LOCKINFO.as_bytes());
    assert_eq!(r.status, 503);
    assert_eq!(r.header("retry-after"), Some("1"));
    assert_eq!(locks.len(), 2);
    let token = locks.list()[0].token.clone();
    assert!(locks.remove(&token));
    assert_eq!(srv.req("LOCK", "/c", &[], LOCKINFO.as_bytes()).status, 201);
}

#[test]
fn locks_belong_to_their_user() {
    let srv = Server::start(by_field(WebDav::new(MemFs::new())));
    let l = srv.req("LOCK", "/f", &[("x-user", "alice")], LOCKINFO.as_bytes());
    assert_eq!(l.status, 201);
    let t = lock_token(&l);
    let iff = format!("(<{t}>)");
    // Bob's request with alice's token: as if no token came.
    let r = srv.req("PUT", "/f", &[("x-user", "bob"), ("if", &iff)], b"b");
    assert_eq!(r.status, 423);
    let r = srv.req("PUT", "/f", &[("if", &iff)], b"anon");
    assert_eq!(r.status, 423);
    let unlock = format!("<{t}>");
    let r = srv.req(
        "UNLOCK",
        "/f",
        &[("x-user", "bob"), ("lock-token", &unlock)],
        b"",
    );
    assert_eq!(r.status, 403);
    // A refresh by another user.
    let r = srv.req("LOCK", "/f", &[("x-user", "bob"), ("if", &iff)], b"");
    assert_eq!(r.status, 403);
    let r = srv.req("LOCK", "/f", &[("x-user", "alice"), ("if", &iff)], b"");
    assert_eq!(r.status, 200);
    let r = srv.req("PUT", "/f", &[("x-user", "alice"), ("if", &iff)], b"a");
    assert_eq!(r.status, 204);
    let r = srv.req(
        "UNLOCK",
        "/f",
        &[("x-user", "alice"), ("lock-token", &unlock)],
        b"",
    );
    assert_eq!(r.status, 204);
}

#[test]
fn rfc4918_alone() {
    let srv = Server::start(WebDav::new(MemFs::new()).extensions(false));
    let o = srv.req("OPTIONS", "/", &[], b"");
    assert_eq!(o.header("dav"), Some("1, 2"));
    assert!(!o.header("allow").unwrap().contains("ACL"));
    assert_eq!(o.header("dasl"), None);
    for m in [
        "ACL",
        "SEARCH",
        "REPORT",
        "VERSION-CONTROL",
        "CHECKOUT",
        "MKWORKSPACE",
    ] {
        assert_eq!(srv.req(m, "/", &[], b"").status, 405, "{m}");
    }
    assert_eq!(
        srv.req("PROPFIND", "/.webdav/", &[("depth", "0")], b"")
            .status,
        404
    );
    assert_eq!(srv.req("PUT", "/.webdav/x", &[], b"x").status, 404);
    // `?version=` is a query like any other.
    assert_eq!(srv.req("PUT", "/f?version=1", &[], b"v").status, 201);
    assert_eq!(srv.req("GET", "/f?version=9", &[], b"").text(), "v");
}

/// A tree whose calls wait while `gate` is closed.
struct Gated {
    fs: MemFs,
    gate: Arc<(Mutex<bool>, Condvar)>,
}

impl Gated {
    fn wait(&self) {
        let (m, c) = &*self.gate;
        let mut open = m.lock().unwrap();
        while !*open {
            open = c.wait(open).unwrap();
        }
    }
}

impl FileSystem for Gated {
    fn metadata(&self, path: &DavPath) -> io::Result<Metadata> {
        self.wait();
        self.fs.metadata(path)
    }
    fn read_dir(&self, path: &DavPath) -> io::Result<Vec<String>> {
        self.fs.read_dir(path)
    }
    fn read(&self, path: &DavPath) -> io::Result<Content> {
        self.fs.read(path)
    }
    fn write(&self, path: &DavPath, data: &[u8]) -> io::Result<()> {
        self.fs.write(path, data)
    }
    fn create_dir(&self, path: &DavPath) -> io::Result<()> {
        self.fs.create_dir(path)
    }
    fn remove_file(&self, path: &DavPath) -> io::Result<()> {
        self.fs.remove_file(path)
    }
    fn remove_dir(&self, path: &DavPath) -> io::Result<()> {
        self.fs.remove_dir(path)
    }
    fn rename(&self, from: &DavPath, to: &DavPath) -> io::Result<()> {
        self.fs.rename(from, to)
    }
}

fn open(gate: &Arc<(Mutex<bool>, Condvar)>, on: bool) {
    *gate.0.lock().unwrap() = on;
    gate.1.notify_all();
}

#[test]
fn a_held_pool_answers_503_past_the_wait() {
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let fs = Gated {
        fs: MemFs::new(),
        gate: gate.clone(),
    };
    let pool = Pool::new({
        let mut c = PoolConfig::default();
        c.min_threads = 1;
        c.max_threads = 1;
        c.queue_capacity = 1;
        c.name = "dav-test".into();
        c
    });
    let refused = Arc::new(AtomicUsize::new(0));
    let r2 = refused.clone();
    let srv = Server::start(
        WebDav::new(fs)
            .pool(pool, Duration::from_millis(300))
            .on_refused(move || {
                r2.fetch_add(1, Ordering::SeqCst);
            }),
    );
    let addr = srv.addr();
    // The first request holds the pool's one worker on the closed gate.
    let held = std::thread::spawn(move || request(addr, "PROPFIND", "/", &[("depth", "0")], b""));
    std::thread::sleep(Duration::from_millis(100));
    // The second waits in the queue and is answered past the wait.
    let waiting =
        std::thread::spawn(move || request(addr, "PROPFIND", "/", &[("depth", "0")], b""));
    std::thread::sleep(Duration::from_millis(50));
    // The third finds the queue full: 503 at once.
    let t = Instant::now();
    let full = srv.req("PROPFIND", "/", &[("depth", "0")], b"");
    assert_eq!(full.status, 503);
    assert!(
        t.elapsed() < Duration::from_millis(250),
        "{:?}",
        t.elapsed()
    );
    let w = waiting.join().unwrap();
    assert_eq!(w.status, 503);
    assert_eq!(w.header("retry-after"), Some("1"));
    // A PUT is refused the same way while the worker is held.
    let p = srv.req("PUT", "/f", &[], b"data");
    assert_eq!(p.status, 503);
    open(&gate, true);
    assert_eq!(held.join().unwrap().status, 207);
    assert_eq!(srv.req("PUT", "/f", &[], b"data").status, 201);
    assert!(refused.load(Ordering::SeqCst) >= 3);
}

type Puts = Arc<Mutex<Vec<(String, u64, Option<io::ErrorKind>)>>>;

fn hooked(dav: WebDav, puts: &Puts) -> WebDav {
    let puts = puts.clone();
    dav.on_put(move |p, n, e| {
        puts.lock()
            .unwrap()
            .push((p.as_str().to_owned(), n, e.map(io::Error::kind)));
    })
}

fn wait_for(puts: &Puts, n: usize) -> Vec<(String, u64, Option<io::ErrorKind>)> {
    let t = Instant::now();
    while puts.lock().unwrap().len() < n && t.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(10));
    }
    puts.lock().unwrap().clone()
}

#[test]
fn the_put_hook() {
    let puts: Puts = Arc::default();
    let srv = Server::start(hooked(WebDav::new(MemFs::new()).max_put_bytes(1000), &puts));
    assert_eq!(srv.req("PUT", "/a", &[], &[b'a'; 600]).status, 201);
    assert_eq!(wait_for(&puts, 1)[0], ("/a".to_owned(), 600, None));
    // Streamed past the bound (no length: chunked).
    let mut s = TcpStream::connect(srv.addr()).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(b"PUT /b HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n")
        .unwrap();
    for i in 0..4 {
        let _ = s.write_all(b"190\r\n");
        let _ = s.write_all(&[b'b'; 400]);
        let _ = s.write_all(b"\r\n");
        if i == 0 {
            // Taken up and writing before the body passes the bound: the hook is told of
            // uploads that got as far as a writer.
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    let mut got = Vec::new();
    let _ = s.read_to_end(&mut got);
    assert!(
        got.starts_with(b"HTTP/1.1 413"),
        "{}",
        String::from_utf8_lossy(&got)
    );
    let p = wait_for(&puts, 2);
    assert_eq!(p[1].0, "/b");
    assert_eq!(p[1].2, Some(io::ErrorKind::FileTooLarge));
    assert_eq!(srv.req("GET", "/b", &[], b"").status, 404);
    // A client gone mid-body.
    let mut s = TcpStream::connect(srv.addr()).unwrap();
    s.write_all(b"PUT /c HTTP/1.1\r\nHost: x\r\nContent-Length: 900\r\n\r\n")
        .unwrap();
    s.write_all(&[b'c'; 300]).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    drop(s);
    let p = wait_for(&puts, 3);
    assert_eq!(p[2].0, "/c");
    assert!(p[2].1 <= 300);
    assert_eq!(p[2].2, Some(io::ErrorKind::UnexpectedEof));
    assert_eq!(srv.req("GET", "/c", &[], b"").status, 404);
}

#[test]
fn shared_state() {
    let fs = Arc::new(MemFs::new());
    let first = WebDav::new(fs.clone());
    // A second server for another configuration of the same tree, sharing the state.
    let second = WebDav::new(fs).read_only(false).with_state(first.state());
    let a = Server::start(first);
    let b = Server::start(second);
    let l = a.req("LOCK", "/f", &[], LOCKINFO.as_bytes());
    assert_eq!(l.status, 201);
    assert_eq!(b.req("PUT", "/f", &[], b"x").status, 423);
    let iff = format!("(<{}>)", lock_token(&l));
    assert_eq!(b.req("PUT", "/f", &[("if", &iff)], b"x").status, 204);
    let prop = r#"<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><x:color xmlns:x="urn:x">red</x:color></D:prop></D:set></D:propertyupdate>"#;
    assert_eq!(
        b.req("PROPPATCH", "/f", &[("if", &iff)], prop.as_bytes())
            .status,
        207
    );
    let find =
        r#"<D:propfind xmlns:D="DAV:"><D:prop><x:color xmlns:x="urn:x"/></D:prop></D:propfind>"#;
    let r = a.req("PROPFIND", "/f", &[("depth", "0")], find.as_bytes());
    assert!(r.text().contains("red"), "{}", r.text());
}

/// A lock system out of reach, or back.
struct Flaky {
    up: Mutex<bool>,
    mem: MemLocks,
}

impl Flaky {
    fn reach(&self) -> Result<(), LockError> {
        if *self.up.lock().unwrap() {
            Ok(())
        } else {
            Err(LockError::Unavailable("down".into()))
        }
    }
}

impl LockSystem for Flaky {
    fn lock(&self, new: NewLock) -> Result<Lock, LockError> {
        self.reach()?;
        self.mem.lock(new)
    }
    fn refresh(
        &self,
        token: &str,
        path: &DavPath,
        timeout: Option<Duration>,
    ) -> Result<Option<Lock>, LockError> {
        self.reach()?;
        self.mem.refresh(token, path, timeout)
    }
    fn unlock(&self, token: &str, path: &DavPath) -> Result<bool, LockError> {
        self.reach()?;
        self.mem.unlock(token, path)
    }
    fn get(&self, token: &str) -> Result<Option<Lock>, LockError> {
        self.reach()?;
        self.mem.get(token)
    }
    fn covering(&self, path: &DavPath) -> Result<Vec<Lock>, LockError> {
        self.reach()?;
        self.mem.covering(path)
    }
    fn check(&self, path: &DavPath, deep: bool, submitted: &[String]) -> Result<(), LockError> {
        self.reach()?;
        self.mem.check(path, deep, submitted)
    }
    fn remove_tree(&self, path: &DavPath) -> Result<(), LockError> {
        self.reach()?;
        self.mem.remove_tree(path)
    }
}

#[test]
fn a_lock_system_out_of_reach() {
    let flaky = Arc::new(Flaky {
        up: Mutex::new(true),
        mem: MemLocks::default(),
    });
    let srv = Server::start(WebDav::new(MemFs::new()).lock_system(flaky.clone()));
    let l = srv.req("LOCK", "/f", &[], LOCKINFO.as_bytes());
    assert_eq!(l.status, 201);
    let iff = format!("(<{}>)", lock_token(&l));
    *flaky.up.lock().unwrap() = false;
    for (m, h) in [
        ("PUT", vec![]),
        ("PUT", vec![("if", iff.as_str())]),
        ("LOCK", vec![]),
        ("DELETE", vec![]),
    ] {
        let body = if m == "LOCK" {
            LOCKINFO.as_bytes()
        } else {
            b"x"
        };
        let target = if m == "DELETE" { "/f" } else { "/g" };
        let r = srv.req(m, target, &h, body);
        assert_eq!(r.status, 503, "{m} {h:?}");
        assert_eq!(r.header("retry-after"), Some("1"));
    }
    assert_eq!(srv.req("GET", "/f", &[], b"").status, 200);
    let r = srv.req("PROPFIND", "/f", &[("depth", "0")], b"");
    assert_eq!(r.status, 207);
    assert!(!r.text().contains("urn:uuid"), "{}", r.text());
    *flaky.up.lock().unwrap() = true;
    assert_eq!(srv.req("PUT", "/f", &[], b"x").status, 423);
    assert_eq!(srv.req("PUT", "/f", &[("if", &iff)], b"x").status, 204);
}

/// A lock system that records the calls made to it.
#[derive(Default)]
struct Counted {
    calls: Mutex<Vec<&'static str>>,
    mem: MemLocks,
}

impl Counted {
    fn note(&self, c: &'static str) {
        self.calls.lock().unwrap().push(c);
    }

    fn take(&self) -> Vec<&'static str> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }
}

impl LockSystem for Counted {
    fn lock(&self, new: NewLock) -> Result<Lock, LockError> {
        self.note("lock");
        self.mem.lock(new)
    }
    fn refresh(
        &self,
        token: &str,
        path: &DavPath,
        timeout: Option<Duration>,
    ) -> Result<Option<Lock>, LockError> {
        self.note("refresh");
        self.mem.refresh(token, path, timeout)
    }
    fn unlock(&self, token: &str, path: &DavPath) -> Result<bool, LockError> {
        self.note("unlock");
        self.mem.unlock(token, path)
    }
    fn release(&self, lock: &Lock) -> Result<bool, LockError> {
        self.note("release");
        self.mem.release(lock)
    }
    fn get(&self, token: &str) -> Result<Option<Lock>, LockError> {
        self.note("get");
        self.mem.get(token)
    }
    fn covering(&self, path: &DavPath) -> Result<Vec<Lock>, LockError> {
        self.note("covering");
        self.mem.covering(path)
    }
    fn check(&self, path: &DavPath, deep: bool, submitted: &[String]) -> Result<(), LockError> {
        self.note("check");
        self.mem.check(path, deep, submitted)
    }
    fn remove_tree(&self, path: &DavPath) -> Result<(), LockError> {
        self.note("remove_tree");
        self.mem.remove_tree(path)
    }
}

/// `UNLOCK` looks its lock up once and releases it: two calls, each a round trip for a lock
/// system kept elsewhere (Redis); a token that does not cover the URL is answered on the lookup.
#[test]
fn unlock_looks_its_lock_up_once() {
    let counted = Arc::new(Counted::default());
    let srv = Server::start(WebDav::new(MemFs::new()).lock_system(counted.clone()));
    let l = srv.req("LOCK", "/f", &[], LOCKINFO.as_bytes());
    assert_eq!(l.status, 201);
    let tok = format!("<{}>", lock_token(&l));
    assert_eq!(srv.req("PUT", "/g", &[], b"x").status, 201);
    counted.take();
    assert_eq!(
        srv.req("UNLOCK", "/g", &[("lock-token", &tok)], b"").status,
        409
    );
    assert_eq!(counted.take(), ["get"]);
    assert_eq!(
        srv.req("UNLOCK", "/f", &[("lock-token", &tok)], b"").status,
        204
    );
    assert_eq!(counted.take(), ["get", "release"]);
    assert_eq!(
        srv.req("UNLOCK", "/f", &[("lock-token", &tok)], b"").status,
        409
    );
    assert_eq!(counted.take(), ["get"]);
}
