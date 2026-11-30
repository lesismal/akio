//! `Expect: 100-continue` (ADR-209, akit A332): the HTTP/1 client holds a body given whole after
//! the head until the server's `100 Continue`, or until its wait ends; a final answer first ends
//! the request with the body unsent (a redirect then carries it to its target, so it crosses the
//! network once). The server answers `100 Continue` in its turn among pipelined responses, and a
//! streaming handler that answers before reading the body is not sent one.
#![allow(missing_docs)]
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

use akio::{Config, Engine, Listener};
use akio_http::{
    BodyEvent, Context, HttpConfig, Response, Router, Streaming,
    client::{Client, ClientOptions, ClientRequest, RedirectPolicy},
    serve_with,
};

const BODY: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
/// Longer than any loopback round trip, short enough for a test.
const WAIT: Duration = Duration::from_millis(300);

fn engine() -> Arc<Engine> {
    let e = Engine::builder().client_threads(2).build().unwrap();
    e.start().unwrap();
    Arc::new(e)
}

fn stop(e: &Engine) {
    e.shutdown();
    e.wait();
}

fn client(e: &Arc<Engine>, wait: Option<Duration>) -> Client {
    let mut o = ClientOptions::default();
    o.expect_continue_timeout = wait;
    Client::new(e.clone()).with_options(o)
}

fn post(url: &str) -> ClientRequest {
    ClientRequest::post(url, BODY.to_vec())
        .header("Expect", "100-continue")
        .timeout(Duration::from_secs(10))
}

/// A one-connection scripted server; the script's result comes back on the receiver.
fn scripted<T: Send + 'static>(
    script: impl FnOnce(TcpStream) -> T + Send + 'static,
) -> (String, mpsc::Receiver<T>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let _ = tx.send(script(s));
    });
    (url, rx)
}

/// Reads a request head; returns it.
fn read_head(s: &mut TcpStream) -> String {
    let mut got = Vec::new();
    let mut b = [0u8; 1];
    while !got.ends_with(b"\r\n\r\n") {
        assert_eq!(s.read(&mut b).unwrap(), 1, "the client closed mid-head");
        got.push(b[0]);
    }
    String::from_utf8(got).unwrap()
}

/// Whether anything arrives within `d` (and nothing before it): `Some(n)` bytes, or `None`.
fn arrives_within(s: &mut TcpStream, d: Duration) -> Option<usize> {
    s.set_read_timeout(Some(d)).unwrap();
    let mut b = [0u8; 4096];
    let r = match s.read(&mut b) {
        Ok(n) => Some(n),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            None
        }
        Err(e) => panic!("{e}"),
    };
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    r
}

fn read_body(s: &mut TcpStream) -> Vec<u8> {
    let mut b = vec![0u8; BODY.len()];
    s.read_exact(&mut b).unwrap();
    b
}

/// The head goes alone; `100 Continue` brings the body, then the answer.
#[test]
fn the_body_waits_for_100_continue() {
    let (url, done) = scripted(|mut s| {
        let head = read_head(&mut s);
        // Nothing past the head while the server has not answered (well within the wait).
        let early = arrives_within(&mut s, WAIT / 3);
        s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
        let body = read_body(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
        (head, early, body)
    });
    let e = engine();
    let c = client(&e, Some(Duration::from_secs(5)));
    let t0 = Instant::now();
    let r = c.send(post(&url)).wait().unwrap();
    assert_eq!((r.status, &r.body[..]), (200, &b"ok"[..]));
    // Well before the 5 s wait: the body went on `100 Continue`.
    assert!(t0.elapsed() < Duration::from_secs(3), "{:?}", t0.elapsed());
    let (head, early, body) = done.recv().unwrap();
    assert!(
        head.to_ascii_lowercase().contains("expect: 100-continue"),
        "{head}"
    );
    assert!(
        head.contains(&format!("Content-Length: {}", BODY.len())),
        "{head}"
    );
    assert_eq!(early, None, "the body came before 100 Continue");
    assert_eq!(body, BODY);
    stop(&e);
}

/// A final status first ends the request: the body is never sent, the connection not reused.
#[test]
fn a_final_status_first_skips_the_body() {
    let (url, done) = scripted(|mut s| {
        read_head(&mut s);
        s.write_all(b"HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        // The client sends nothing more and closes: EOF, no body bytes.
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).unwrap();
        rest
    });
    let e = engine();
    let c = client(&e, Some(Duration::from_secs(5)));
    let r = c.send(post(&url)).wait().unwrap();
    assert_eq!(r.status, 417);
    assert_eq!(
        done.recv().unwrap(),
        b"",
        "body bytes sent after the final answer"
    );
    stop(&e);
}

/// A frontend that redirects before the body (Doris / StarRocks Stream Load): the body crosses
/// the network once, to the backend.
#[test]
fn a_redirect_before_the_body_sends_it_once_to_the_target() {
    let (backend, be) = scripted(|mut s| {
        let head = read_head(&mut s);
        s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
        let body = read_body(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nloaded")
            .unwrap();
        (head, body)
    });
    let target = format!("{backend}/api/db/tbl/_stream_load");
    let (frontend, fe) = scripted(move |mut s| {
        read_head(&mut s);
        s.write_all(
            format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: {target}\r\nContent-Length: 0\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).unwrap();
        rest
    });
    let e = engine();
    let c = client(&e, Some(Duration::from_secs(5))).with_redirects(RedirectPolicy::limit(3));
    let r = c
        .send(post(&format!("{frontend}/api/db/tbl/_stream_load")).header("label", "l1"))
        .wait()
        .unwrap();
    assert_eq!((r.status, &r.body[..]), (200, &b"loaded"[..]));
    assert!(
        r.url.ends_with("/_stream_load") && r.url.starts_with(&backend),
        "{}",
        r.url
    );
    assert_eq!(fe.recv().unwrap(), b"", "the frontend got body bytes");
    let (head, body) = be.recv().unwrap();
    assert!(
        head.starts_with("PUT ") || head.starts_with("POST "),
        "{head}"
    );
    assert!(head.contains("label: l1"), "{head}");
    assert_eq!(body, BODY);
    stop(&e);
}

/// A server that ignores the expectation: the body goes once the wait is over.
#[test]
fn no_answer_sends_the_body_after_the_wait() {
    let (url, done) = scripted(|mut s| {
        read_head(&mut s);
        let t0 = Instant::now();
        let body = read_body(&mut s);
        let waited = t0.elapsed();
        s.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        (body, waited)
    });
    let e = engine();
    let c = client(&e, Some(Duration::from_secs(10)));
    // The request's own wait overrides the client's.
    let r = c
        .send(post(&url).expect_continue_timeout(WAIT))
        .wait()
        .unwrap();
    assert_eq!(r.status, 201);
    let (body, waited) = done.recv().unwrap();
    assert_eq!(body, BODY);
    assert!(
        waited + Duration::from_millis(50) >= WAIT,
        "the body came after {waited:?}"
    );
    assert!(
        waited < Duration::from_secs(5),
        "the body came after {waited:?}"
    );
    stop(&e);
}

/// Without a wait set the body goes with the head, whatever the fields say.
#[test]
fn without_a_wait_the_body_goes_with_the_head() {
    let (url, done) = scripted(|mut s| {
        read_head(&mut s);
        let body = read_body(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        body
    });
    let e = engine();
    let r = client(&e, None).send(post(&url)).wait().unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(done.recv().unwrap(), BODY);
    stop(&e);
}

// ---- the server ------------------------------------------------------------------------------

fn app() -> Router {
    Router::new()
        .post("/echo", |ctx: &mut Context| {
            let b = ctx.body().to_vec();
            ctx.bytes(200, "application/octet-stream", b);
        })
        .post("/fast", |ctx: &mut Context| ctx.text(200, "fast"))
        .post(
            "/redirect",
            Streaming(|ctx: &mut Context| {
                // Answers from the head alone, as a Stream Load frontend does.
                ctx.text(307, "elsewhere");
            }),
        )
        .post(
            "/detached",
            Streaming(|ctx: &mut Context| {
                // Takes its responder to answer later, as a reverse proxy streaming the body
                // upstream does: it still wants the body.
                let mut d = ctx.detach();
                let mut n = 0;
                ctx.on_body(move |_ctx, ev| match ev {
                    BodyEvent::Chunk(b) => n += b.len(),
                    BodyEvent::End(_) => {
                        if let Some(d) = d.take() {
                            d.respond(Response::text(200, n.to_string()));
                        }
                    }
                    BodyEvent::TooLarge => {}
                });
            }),
        )
        .post(
            "/stream",
            Streaming(|ctx: &mut Context| {
                let mut n = 0;
                ctx.on_body(move |ctx, ev| match ev {
                    BodyEvent::Chunk(b) => n += b.len(),
                    BodyEvent::End(_) => ctx.text(200, n.to_string()),
                    BodyEvent::TooLarge => {}
                });
            }),
        )
}

fn server() -> Arc<Engine> {
    let e = Arc::new(
        Engine::builder()
            .config({
                let mut v = Config::default();
                v.shutdown_timeout = Duration::from_millis(300);
                v
            })
            .listen(
                Listener::tcp("127.0.0.1:0".parse().unwrap())
                    .threads(1)
                    .serve(serve_with(HttpConfig::default(), app())),
            )
            .build()
            .unwrap(),
    );
    e.start().unwrap();
    e
}

fn connect(e: &Engine) -> TcpStream {
    let s = TcpStream::connect(e.local_addrs()[0]).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s
}

/// Reads one response (head and a `Content-Length` body) and returns status and body.
fn read_response(s: &mut TcpStream) -> (u16, Vec<u8>) {
    let head = read_head(s);
    let status = head[9..12].parse().unwrap();
    let len = head
        .lines()
        .find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).unwrap();
    (status, body)
}

fn expect_head(path: &str, len: usize) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {len}\r\nExpect: 100-continue\r\n\r\n"
    )
}

/// A streaming handler that answers from the head alone gets no `100 Continue` sent for it:
/// its answer is the first thing back.
#[test]
fn a_handler_that_answers_before_the_body_sends_no_100() {
    let e = server();
    let mut s = connect(&e);
    s.write_all(expect_head("/redirect", 4).as_bytes()).unwrap();
    let (status, body) = read_response(&mut s);
    assert_eq!((status, &body[..]), (307, &b"elsewhere"[..]));
    // The client may still send the body it announced: it is read and dropped, and the
    // connection serves the next request.
    s.write_all(b"data").unwrap();
    s.write_all(b"POST /fast HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
        .unwrap();
    assert_eq!(read_response(&mut s), (200, b"fast".to_vec()));
    stop(&e);
}

/// A streaming handler that reads the body gets `100 Continue` sent for it.
#[test]
fn a_streaming_handler_that_reads_gets_100() {
    let e = server();
    let mut s = connect(&e);
    s.write_all(expect_head("/stream", 4).as_bytes()).unwrap();
    let mut b = [0u8; 25];
    s.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"HTTP/1.1 100 Continue\r\n\r\n");
    s.write_all(b"data").unwrap();
    assert_eq!(read_response(&mut s), (200, b"4".to_vec()));
    stop(&e);
}

/// A streaming handler that detached (answering later, from the body's end) still wants the
/// body: it gets `100 Continue` (akit's reverse proxy, `h1_expect_100_continue`).
#[test]
fn a_detached_streaming_handler_gets_100() {
    let e = server();
    let mut s = connect(&e);
    s.write_all(expect_head("/detached", 4).as_bytes()).unwrap();
    let mut b = [0u8; 25];
    s.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"HTTP/1.1 100 Continue\r\n\r\n");
    s.write_all(b"data").unwrap();
    assert_eq!(read_response(&mut s), (200, b"4".to_vec()));
    stop(&e);
}

/// `100 Continue` comes in its turn: after the answers of the requests pipelined before it.
#[test]
fn pipelined_100_continue_keeps_its_place() {
    let e = server();
    let mut s = connect(&e);
    let mut first = b"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\none".to_vec();
    first.extend_from_slice(expect_head("/echo", 3).as_bytes());
    s.write_all(&first).unwrap();
    assert_eq!(read_response(&mut s), (200, b"one".to_vec()));
    let mut b = [0u8; 25];
    s.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"HTTP/1.1 100 Continue\r\n\r\n");
    s.write_all(b"two").unwrap();
    assert_eq!(read_response(&mut s), (200, b"two".to_vec()));
    stop(&e);
}

/// End to end: akio's client and server.
#[test]
fn client_and_server_together() {
    let srv = server();
    let url = format!("http://{}/echo", srv.local_addrs()[0]);
    let e = engine();
    let c = client(&e, Some(Duration::from_secs(5)));
    let t0 = Instant::now();
    let r = c.send(post(&url)).wait().unwrap();
    assert_eq!((r.status, &r.body[..]), (200, BODY));
    assert!(t0.elapsed() < Duration::from_secs(3), "{:?}", t0.elapsed());
    stop(&e);
    stop(&srv);
}
