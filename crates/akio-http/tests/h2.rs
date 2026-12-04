//! HTTP/2 end to end: our client against our server, h2c upgrade, TLS with ALPN, push, streams.
#![allow(missing_docs)]
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    sync::Arc,
    thread,
    time::Duration,
};

use akio::{Backend, Config, Engine, Listener, UringConfig, tls::Tls};
use akio_http::{
    BodyEvent, Context, Headers, Router, Streaming,
    client::ClientRequest,
    h2client::{H2Client, H2Options, NotH2},
    serve,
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

fn app() -> Router {
    Router::new()
        .get("/hello", |ctx: &mut Context| ctx.text(200, "hello h2"))
        .post("/echo", |ctx: &mut Context| {
            let b = ctx.body().to_vec();
            ctx.bytes(200, "application/octet-stream", b);
        })
        .get("/big/:n", |ctx: &mut Context| {
            let n: usize = ctx.param("n").unwrap().parse().unwrap();
            ctx.bytes(200, "application/octet-stream", pattern(n));
        })
        .get("/nodate", |ctx: &mut Context| {
            let mut r = akio_http::Response::text(200, "no date");
            r.set_date_header(false);
            ctx.respond(r);
        })
        .get("/nodate-stream", |ctx: &mut Context| {
            let mut head = akio_http::Response::new(200);
            head.set_date_header(false);
            let s = ctx.stream_head(head).unwrap();
            s.write(b"streamed").unwrap();
            s.finish();
        })
        .get("/sse", |ctx: &mut Context| {
            let s = ctx.stream_response(200, Headers::new()).unwrap();
            thread::spawn(move || {
                for i in 0..5 {
                    s.write(format!("event {i};").as_bytes()).unwrap();
                    thread::sleep(Duration::from_millis(10));
                }
                s.finish();
            });
        })
        .post(
            "/sum",
            Streaming(|ctx: &mut Context| {
                let mut sum = 0usize;
                ctx.on_body(move |ctx, ev| match ev {
                    BodyEvent::Chunk(b) => sum += b.len(),
                    BodyEvent::End(_) => ctx.text(200, sum.to_string()),
                    BodyEvent::TooLarge => {}
                });
            }),
        )
        .get("/page", |ctx: &mut Context| {
            let pushed = ctx.push("/style.css");
            ctx.text(200, format!("page pushed={pushed}"));
        })
        .get("/style.css", |ctx: &mut Context| {
            ctx.bytes(200, "text/css", b"body{}".to_vec());
        })
        .get("/slow", |ctx: &mut Context| {
            let d = ctx.detach().unwrap();
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(150));
                d.respond(akio_http::Response::text(200, "slow done"));
            });
        })
        .get("/headers", |ctx: &mut Context| {
            let ua = ctx.header("x-custom").unwrap_or("-").to_owned();
            let cookie = ctx.header("cookie").unwrap_or("-").to_owned();
            ctx.text(
                200,
                format!("{ua}|{cookie}|{}", ctx.header("host").unwrap_or("?")),
            );
        })
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 13 % 251) as u8).collect()
}

fn start(acceptor: impl akio::Acceptor) -> Arc<Engine> {
    let e = Arc::new(
        Engine::builder()
            .config({
                let mut v = Config::default();
                v.shutdown_timeout = Duration::from_millis(800);
                v
            })
            .listen(
                Listener::tcp("127.0.0.1:0".parse().unwrap())
                    .backend(backend())
                    .threads(2)
                    .serve(acceptor),
            )
            .client_threads(2)
            .build()
            .unwrap(),
    );
    e.start().unwrap();
    e
}

fn stop(e: &Engine) {
    e.shutdown();
    e.wait();
}

fn connect(e: &Engine, opts: H2Options) -> (H2Client, String) {
    let addr = e.local_addrs()[0];
    let c = H2Client::dial_blocking(e, addr, None, opts).unwrap();
    (c, format!("http://{addr}"))
}

/// Requests on one HTTP/2 connection reuse a finished request's target buffer (ADR-025):
/// each still sees exactly its own target, long or short, detached or not.
#[test]
fn targets_reuse_the_buffer_and_stay_exact() {
    let app = Router::new()
        .get("/t/*rest", |ctx: &mut Context| {
            let t = ctx.req().target.clone();
            ctx.text(200, t);
        })
        .get("/d/*rest", |ctx: &mut Context| {
            let d = ctx.detach().unwrap();
            thread::spawn(move || {
                let t = d.req().target.clone();
                d.respond(akio_http::Response::text(200, t));
            });
        });
    let e = start(serve(app));
    let (c, base) = connect(&e, H2Options::default());
    let long = format!("/t/{}", "y".repeat(1500));
    for t in [
        "/t/a-fairly-long-first-target?q=1",
        "/t/b",
        "/d/detached",
        "/t/c?q",
        &long,
        "/t/d",
    ] {
        let r = c
            .send(ClientRequest::get(&format!("{base}{t}")))
            .wait()
            .unwrap();
        assert_eq!(String::from_utf8(r.body).unwrap(), t);
    }
    stop(&e);
}

/// A `&'static str` of `len` bytes (a repeating pattern, so a byte out of place shows).
fn text_of(len: usize) -> &'static str {
    static S: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    &S.get_or_init(|| {
        (0..400_000)
            .map(|i| char::from(b'a' + (i % 23) as u8))
            .collect()
    })[..len]
}

/// Body lengths around the pool's size classes, for `text(200, &str)` bodies (ADR-081).
const TEXT_LENS: [usize; 9] = [13, 0, 511, 512, 513, 5000, 300_000, 1, 16384];

/// `text(200, &str)` bodies in pool buffers (ADR-081): every size, sent here or from another
/// thread, arrives exactly, one request after another on a connection.
#[test]
fn text_bodies_reuse_pool_buffers_and_stay_exact() {
    let app = Router::new()
        .get("/s/:len", |ctx: &mut Context| {
            let len: usize = ctx.param("len").unwrap().parse().unwrap();
            ctx.text(200, text_of(len));
        })
        .get("/sd/:len", |ctx: &mut Context| {
            let len: usize = ctx.param("len").unwrap().parse().unwrap();
            let d = ctx.detach().unwrap();
            thread::spawn(move || d.respond(akio_http::Response::text(200, text_of(len))));
        });
    let e = start(serve(app));
    let (c, base) = connect(&e, H2Options::default());
    for round in 0..3 {
        for len in TEXT_LENS {
            let p = format!("/{}/{len}", if round == 1 { "sd" } else { "s" });
            let r = c
                .send(ClientRequest::get(&format!("{base}{p}")))
                .wait()
                .unwrap();
            assert_eq!(r.status, 200, "{p}");
            assert!(r.body == text_of(len).as_bytes(), "{p}: body differs");
        }
    }
    stop(&e);
}

/// Echoes the request's `x-` fields in order and answers with `:n` extra fields `r-0`, `r-1`...
/// (from another thread when the path starts with `/hd/`).
fn echo_fields(ctx: &mut Context) {
    let n: usize = ctx.param("n").unwrap().parse().unwrap();
    let body: String = ctx
        .req()
        .headers
        .iter()
        .filter(|(k, _)| k.starts_with("x-"))
        .map(|(k, v)| format!("{k}={v};"))
        .collect();
    let mut r = akio_http::Response::text(200, body);
    for i in 0..n {
        r = r.header(&format!("r-{i}"), format!("v{i}"));
    }
    if ctx.path().starts_with("/hd/") {
        let d = ctx.detach().unwrap();
        thread::spawn(move || d.respond(r));
    } else {
        ctx.respond(r);
    }
}

/// Request and response heads of every size, one after another on a connection, as the
/// per-thread spare header storage sees them (ADR-081): `(path, request x- fields)`.
fn field_cases() -> Vec<(String, Vec<(String, String)>)> {
    let f = |n: &str, v: &str| (n.to_owned(), v.to_owned());
    vec![
        (
            "/h/5".into(),
            (0..10)
                .map(|i| f(&format!("x-f{i}"), &"v".repeat(i)))
                .collect(),
        ),
        ("/h/0".into(), vec![f("x-one", "1")]),
        ("/h/3".into(), vec![f("x-big", &"b".repeat(5000))]),
        ("/h/0".into(), vec![]),
        (
            "/hd/4".into(),
            vec![f("x-d1", "a"), f("x-d2", "b"), f("x-d3", "c")],
        ),
        ("/h/1".into(), vec![f("x-two", "2")]),
        (
            "/h/2".into(),
            vec![f("x-m", "m"), f("x-n", ""), f("x-o", "o")],
        ),
    ]
}

/// The fields `echo_fields` should answer `path` with: `(body, r- fields)`.
fn expected(path: &str, fs: &[(String, String)]) -> (String, usize) {
    let body = fs.iter().map(|(n, v)| format!("{n}={v};")).collect();
    (body, path.rsplit('/').next().unwrap().parse().unwrap())
}

/// Each request sees exactly its own fields and each response carries exactly its own,
/// whatever the heads before them on the connection held (ADR-081).
#[test]
fn heads_reuse_header_storage_and_stay_exact() {
    let app = Router::new()
        .get("/h/:n", echo_fields)
        .get("/hd/:n", echo_fields);
    let e = start(serve(app));
    let (c, base) = connect(&e, H2Options::default());
    for _ in 0..2 {
        for (p, fs) in field_cases() {
            let mut req = ClientRequest::get(&format!("{base}{p}"));
            for (n, v) in &fs {
                req = req.header(n, v);
            }
            let r = c.send(req).wait().unwrap();
            let (body, n) = expected(&p, &fs);
            assert_eq!(String::from_utf8(r.body).unwrap(), body, "{p}");
            for i in 0..8 {
                let v = format!("v{i}");
                let got = r.headers.get(&format!("r-{i}"));
                assert_eq!(got, (i < n).then_some(v.as_str()), "{p}");
            }
            assert_eq!(r.headers.get_all("content-type").count(), 1, "{p}");
        }
    }
    stop(&e);
}

/// `Response::set_date_header(false)` sends a response without `date`, whole or streamed
/// (ADR-243); others keep it.
#[test]
fn date_header_can_be_left_out() {
    let e = start(serve(app()));
    let (c, base) = connect(&e, H2Options::default());
    let get = |p: &str| {
        c.send(ClientRequest::get(&format!("{base}{p}")))
            .wait()
            .unwrap()
    };
    let r = get("/nodate");
    assert_eq!((r.status, r.body.as_slice()), (200, &b"no date"[..]));
    assert_eq!(r.headers.get("date"), None);
    let r = get("/nodate-stream");
    assert_eq!((r.status, r.body.as_slice()), (200, &b"streamed"[..]));
    assert_eq!(r.headers.get("date"), None);
    assert!(get("/hello").headers.get("date").is_some());
    stop(&e);
}

#[test]
fn basic_requests_headers_and_bodies() {
    let e = start(serve(app()));
    let (c, base) = connect(&e, H2Options::default());
    let r = c
        .send(ClientRequest::get(&format!("{base}/hello")))
        .wait()
        .unwrap();
    assert_eq!((r.status, r.body.as_slice()), (200, &b"hello h2"[..]));
    assert!(r.headers.get("date").is_some());
    assert_eq!(
        r.headers.get("content-type"),
        Some("text/plain; charset=utf-8")
    );
    let r = c
        .send(ClientRequest::get(&format!("{base}/headers")).header("X-Custom", "v1"))
        .wait()
        .unwrap();
    let host = base.trim_start_matches("http://");
    assert_eq!(r.body, format!("v1|-|{host}").as_bytes());
    assert_eq!(
        c.send(ClientRequest::get(&format!("{base}/nope")))
            .wait()
            .unwrap()
            .status,
        404
    );
    // HEAD has no body but the length.
    let mut head = ClientRequest::get(&format!("{base}/hello"));
    head.method = akio_http::Method::Head;
    let r = c.send(head).wait().unwrap();
    assert_eq!((r.status, r.body.len()), (200, 0));
    assert_eq!(r.headers.get("content-length"), Some("8"));
    stop(&e);
}

#[test]
fn large_bodies_cross_small_flow_control_windows_both_ways() {
    let e = start(serve(app()));
    // 16 KiB windows on the client force WINDOW_UPDATE round trips for the download, and the
    // server's own windows (1 MiB) for the 3 MiB upload.
    let (c, base) = connect(&e, {
        let mut v = H2Options::default();
        v.initial_window = 16 << 10;
        v.conn_window = 64 << 10;
        v
    });
    let r = c
        .send(ClientRequest::get(&format!("{base}/big/3000000")))
        .wait()
        .unwrap();
    assert_eq!(r.body.len(), 3_000_000);
    assert!(r.body == pattern(3_000_000), "download corrupted");
    let up = pattern(3 << 20);
    let r = c
        .send(ClientRequest::post(&format!("{base}/echo"), up))
        .wait()
        .unwrap();
    // The server buffers uploads up to its limit (1 MiB default): bigger ones get a 413.
    assert_eq!(r.status, 413);
    let up = pattern(900_000);
    let r = c
        .send(ClientRequest::post(&format!("{base}/echo"), up.clone()))
        .wait()
        .unwrap();
    assert!(r.body == up, "upload echoed byte for byte");
    stop(&e);
}

#[test]
fn many_concurrent_streams_on_one_connection() {
    let e = start(serve(app()));
    let (c, base) = connect(&e, H2Options::default());
    let futs: Vec<_> = (0..200)
        .map(|i| {
            let body = format!("message-{i}").into_bytes();
            (
                body.clone(),
                c.send(ClientRequest::post(&format!("{base}/echo"), body)),
            )
        })
        .collect();
    for (body, f) in futs {
        assert_eq!(f.wait().unwrap().body, body);
    }
    // Concurrent slow requests overlap instead of queueing behind each other.
    let t = std::time::Instant::now();
    let futs: Vec<_> = (0..20)
        .map(|_| c.send(ClientRequest::get(&format!("{base}/slow"))))
        .collect();
    for f in futs {
        assert_eq!(f.wait().unwrap().body, b"slow done");
    }
    assert!(
        t.elapsed() < Duration::from_millis(1200),
        "multiplexed: {:?}",
        t.elapsed()
    );
    stop(&e);
}

#[test]
fn streamed_responses_and_streamed_request_bodies() {
    let e = start(serve(app()));
    let (c, base) = connect(&e, H2Options::default());
    let r = c
        .send(ClientRequest::get(&format!("{base}/sse")))
        .wait()
        .unwrap();
    assert_eq!(r.body, b"event 0;event 1;event 2;event 3;event 4;");
    // A 4 MiB upload to a streaming handler: no 1 MiB buffering limit applies.
    let up = pattern(4 << 20);
    let r = c
        .send(ClientRequest::post(&format!("{base}/sum"), up))
        .wait()
        .unwrap();
    assert_eq!(r.body, (4usize << 20).to_string().as_bytes());
    stop(&e);
}

#[test]
fn server_push() {
    let e = start(serve(app()));
    let (c, base) = connect(&e, {
        let mut v = H2Options::default();
        v.enable_push = true;
        v
    });
    let r = c
        .send(ClientRequest::get(&format!("{base}/page")))
        .wait()
        .unwrap();
    assert_eq!(r.body, b"page pushed=true");
    assert_eq!(r.pushed.len(), 1);
    assert_eq!(r.pushed[0].0, "/style.css");
    assert_eq!(r.pushed[0].1.body, b"body{}");
    assert_eq!(r.pushed[0].1.headers.get("content-type"), Some("text/css"));
    // A client that disabled push is never pushed to (`push` reports false).
    let (c2, base2) = connect(&e, H2Options::default());
    let r = c2
        .send(ClientRequest::get(&format!("{base2}/page")))
        .wait()
        .unwrap();
    assert_eq!(r.body, b"page pushed=false");
    assert!(r.pushed.is_empty());
    stop(&e);
}

/// Reads one frame from a blocking socket.
fn read_frame(s: &mut TcpStream) -> (u8, u8, u32, Vec<u8>) {
    let mut h = [0u8; 9];
    s.read_exact(&mut h).unwrap();
    let len = u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize;
    let mut p = vec![0; len];
    s.read_exact(&mut p).unwrap();
    (
        h[3],
        h[4],
        u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff,
        p,
    )
}

#[test]
fn h2c_upgrade_from_http1() {
    let e = start(serve(app()));
    let addr: SocketAddr = e.local_addrs()[0];
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    // HTTP2-Settings: an empty SETTINGS payload, base64url ("" is valid).
    s.write_all(
        b"GET /hello HTTP/1.1\r\nHost: x\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: \r\n\r\n",
    )
    .unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut b).unwrap();
        head.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"));
    // Now HTTP/2: our preface and SETTINGS; the response to the upgrade request is stream 1.
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    out.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]); // empty SETTINGS
    s.write_all(&out).unwrap();
    let mut got_status = false;
    let mut body = Vec::new();
    loop {
        let (ty, flags, sid, p) = read_frame(&mut s);
        match ty {
            4 => {
                if flags & 1 == 0 {
                    s.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).unwrap(); // ack the server's
                }
            }
            1 if sid == 1 => got_status = true,
            0 if sid == 1 => {
                body.extend_from_slice(&p);
                if flags & 1 != 0 {
                    break;
                }
            }
            _ => {}
        }
    }
    assert!(got_status);
    assert_eq!(body, b"hello h2");
    stop(&e);
}

#[test]
fn tls_with_alpn_h2_and_http1_on_the_same_listener() {
    let ck = akio_x509::generate_simple_self_signed(["localhost"]).unwrap();
    let cert = ck.0.as_der().to_vec();
    let scfg = akio::tls::ServerConfig::builder(
        vec![akio::tls::Certificate::from_der(cert.clone())],
        akio::tls::PrivateKey::from_pkcs8_der(ck.1.to_pkcs8_der()),
    )
    .alpn(["h2", "http/1.1"])
    .build()
    .unwrap();
    let e = start(Tls::server(scfg, serve(app())));
    let addr = e.local_addrs()[0];
    let mut roots = akio::tls::RootCerts::empty();
    roots.add(&akio::tls::Certificate::from_der(cert)).unwrap();
    let ccfg = akio::tls::ClientConfig::builder()
        .roots(roots)
        .alpn(["h2"])
        .build()
        .unwrap();
    let c =
        H2Client::dial_blocking(&e, addr, Some((ccfg, "localhost")), H2Options::default()).unwrap();
    // Over TLS the dial completes on the server's SETTINGS: its stream limit is known (ADR-110).
    assert_eq!(c.max_concurrent_streams(), 128);
    assert_eq!(c.open_streams(), 0);
    let url = format!("https://localhost:{}", addr.port());
    let r = c
        .send(ClientRequest::get(&format!("{url}/hello")))
        .wait()
        .unwrap();
    assert_eq!(r.body, b"hello h2");
    let r = c
        .send(ClientRequest::get(&format!("{url}/big/500000")))
        .wait()
        .unwrap();
    assert!(r.body == pattern(500_000));
    stop(&e);
}

/// akit's A301: an idle connection of `H2Client::connect` (TLS, Happy Eyeballs) on an engine
/// of its own ends at that engine's graceful shutdown: `wait` does not sit out its 20 s
/// `shutdown_timeout`. The server is on another engine, so only the client can end it.
#[test]
fn tls_connection_idle_at_the_engine_shutdown_ends_at_once() {
    let ck = akio_x509::generate_simple_self_signed(["localhost"]).unwrap();
    let cert = ck.0.as_der().to_vec();
    let scfg = akio::tls::ServerConfig::builder(
        vec![akio::tls::Certificate::from_der(cert.clone())],
        akio::tls::PrivateKey::from_pkcs8_der(ck.1.to_pkcs8_der()),
    )
    .alpn(["h2"])
    .build()
    .unwrap();
    let server = start(Tls::server(scfg, serve(app())));
    let port = server.local_addrs()[0].port();
    let mut roots = akio::tls::RootCerts::empty();
    roots.add(&akio::tls::Certificate::from_der(cert)).unwrap();
    let ccfg = akio::tls::ClientConfig::builder()
        .roots(roots)
        .alpn(["h2"])
        .build()
        .unwrap();
    let e = Arc::new(
        Engine::builder()
            .config({
                let mut v = Config::default();
                v.shutdown_timeout = Duration::from_secs(20);
                v
            })
            .client_threads(1)
            .build()
            .unwrap(),
    );
    e.start().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    H2Client::connect(
        &e,
        "127.0.0.1",
        port,
        Some((ccfg, "localhost")),
        H2Options::default(),
        move |r| {
            let _ = tx.send(r);
        },
    );
    let c = rx.recv_timeout(Duration::from_secs(10)).unwrap().unwrap();
    let url = format!("https://localhost:{port}/hello");
    let r = c.send(ClientRequest::get(&url)).wait().unwrap();
    assert_eq!(r.body, b"hello h2");
    let t0 = std::time::Instant::now();
    stop(&e);
    assert!(t0.elapsed() < Duration::from_secs(10), "{:?}", t0.elapsed());
    assert!(!c.is_open());
    stop(&server);
}

#[test]
fn tls_dial_fails_with_not_h2_when_alpn_chooses_http1() {
    let ck = akio_x509::generate_simple_self_signed(["localhost"]).unwrap();
    let cert = ck.0.as_der().to_vec();
    let scfg = akio::tls::ServerConfig::builder(
        vec![akio::tls::Certificate::from_der(cert.clone())],
        akio::tls::PrivateKey::from_pkcs8_der(ck.1.to_pkcs8_der()),
    )
    .alpn(["http/1.1"])
    .build()
    .unwrap();
    let e = start(Tls::server(scfg, serve(app())));
    let addr = e.local_addrs()[0];
    let mut roots = akio::tls::RootCerts::empty();
    roots.add(&akio::tls::Certificate::from_der(cert)).unwrap();
    let ccfg = akio::tls::ClientConfig::builder()
        .roots(roots)
        .alpn(["h2", "http/1.1"])
        .build()
        .unwrap();
    let err = H2Client::dial_blocking(&e, addr, Some((ccfg, "localhost")), H2Options::default())
        .unwrap_err();
    let not = NotH2::of(&err).unwrap_or_else(|| panic!("{err:?}"));
    assert_eq!(not.alpn.as_deref(), Some(&b"http/1.1"[..]));
    assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
    stop(&e);
}

#[test]
fn graceful_shutdown_sends_goaway_and_lets_streams_finish() {
    let e = start(serve(app()));
    let (c, base) = connect(&e, H2Options::default());
    let slow = c.send(ClientRequest::get(&format!("{base}/slow")));
    thread::sleep(Duration::from_millis(30));
    let e2 = e.clone();
    let waiter = thread::spawn(move || e2.wait());
    e.shutdown();
    assert_eq!(
        slow.wait().unwrap().body,
        b"slow done",
        "in-flight stream completes"
    );
    waiter.join().unwrap();
    assert!(
        c.send(ClientRequest::get(&format!("{base}/hello")))
            .wait()
            .is_err(),
        "no new streams after GOAWAY"
    );
}

/// What a server of HTTP/2 alone (`HttpConfig::http1 = false`, ADR-174) answers `first`: the
/// bytes it sent before it closed the connection.
fn h2_only_answer(e: &Engine, first: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(e.local_addrs()[0]).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(first).unwrap();
    let mut got = Vec::new();
    let mut b = [0u8; 256];
    loop {
        match s.read(&mut b) {
            Ok(0) => return got,
            Ok(n) => got.extend_from_slice(&b[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => return got,
            Err(e) => panic!("read: {e} after {got:?}"),
        }
    }
}

/// `GOAWAY` on stream 0 with last stream 0 and `PROTOCOL_ERROR`.
const GOAWAY_PROTOCOL_ERROR: [u8; 17] = [0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

#[test]
fn h2_only_serves_prior_knowledge_and_refuses_http1() {
    let mut cfg = akio_http::HttpConfig::default();
    cfg.http1 = false;
    let e = start(akio_http::serve_with(cfg, app()));
    // HTTP/2 with prior knowledge is served, many streams on one connection.
    let (c, base) = connect(&e, H2Options::default());
    for _ in 0..3 {
        let r = c
            .send(ClientRequest::get(&format!("{base}/hello")))
            .wait()
            .unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"hello h2");
    }
    // An HTTP/1.1 request: GOAWAY, then closed; no HTTP/1 answer.
    let got = h2_only_answer(&e, b"GET /hello HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(got, GOAWAY_PROTOCOL_ERROR);
    // An h2c upgrade is an HTTP/1.1 request too: no 101.
    let got = h2_only_answer(
        &e,
        b"GET /hello HTTP/1.1\r\nHost: x\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: \r\n\r\n",
    );
    assert_eq!(got, GOAWAY_PROTOCOL_ERROR);
    // A byte off the preface at once, before a whole preface's worth arrived.
    let got = h2_only_answer(&e, b"PRI * HTTP/1.1");
    assert_eq!(got, GOAWAY_PROTOCOL_ERROR);
    // The preface split over writes still starts HTTP/2.
    let mut s = TcpStream::connect(e.local_addrs()[0]).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"PRI * HTTP/2.0\r\n").unwrap();
    thread::sleep(Duration::from_millis(50));
    s.write_all(b"\r\nSM\r\n\r\n").unwrap();
    s.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).unwrap(); // empty SETTINGS
    let (ty, _, sid, _) = read_frame(&mut s);
    assert_eq!((ty, sid), (4, 0), "the server's SETTINGS");
    drop(s);
    stop(&e);
}

#[test]
fn h2_only_without_h2_serves_nothing_and_http1_stays_the_default() {
    assert!(akio_http::HttpConfig::default().http1);
    let mut cfg = akio_http::HttpConfig::default();
    cfg.http1 = false;
    cfg.h2 = None;
    let e = start(akio_http::serve_with(cfg, app()));
    assert!(h2_only_answer(&e, b"GET /hello HTTP/1.1\r\nHost: x\r\n\r\n").is_empty());
    assert!(h2_only_answer(&e, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").is_empty());
    stop(&e);
    // The default serves both.
    let e = start(serve(app()));
    let got = h2_only_answer(
        &e,
        b"GET /hello HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    assert!(got.starts_with(b"HTTP/1.1 200"), "{got:?}");
    // An extension method (WebDAV's, ADR-212) opening the connection is HTTP/1 too, not a
    // mangled preface.
    for m in ["PROPFIND", "MKCOL", "LOCK", "X-CUSTOM_1"] {
        let req = format!("{m} /hello HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        let got = h2_only_answer(&e, req.as_bytes());
        assert!(got.starts_with(b"HTTP/1.1 "), "{m}: {got:?}");
    }
    // Bytes that are no request line still get the GOAWAY.
    let got = h2_only_answer(
        &e,
        b"\x00\x00\x12\x04\x00\x00\x00\x00\x00 and the rest of the frame",
    );
    assert_eq!(got, GOAWAY_PROTOCOL_ERROR);
    let (c, base) = connect(&e, H2Options::default());
    let r = c
        .send(ClientRequest::get(&format!("{base}/hello")))
        .wait()
        .unwrap();
    assert_eq!(r.status, 200);
    stop(&e);
}
