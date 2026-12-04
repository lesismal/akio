//! HTTP/1 requests are parsed into the thread's spare request, which the last request handed
//! back (ADR-242): nothing of an earlier request shows in a later one, on one connection and
//! across connections of the thread, in one read or apart.
#![allow(missing_docs)]

use std::sync::{Arc, Mutex};

use akio_core::{Acceptor, Config, Conn, ConnInner, Handler, LoopLink, Task};
use akio_http::{Context, HttpConfig, Router, serve_with};

struct NullLink;

impl LoopLink for NullLink {
    fn wake_conn(&self, _id: u64) {}
    fn close_conn(&self, _id: u64, _err: Option<std::io::Error>) {}
    fn post_task(&self, _id: u64, _task: Task) {}
}

/// What a handler saw of its request.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    method: String,
    target: String,
    raw_target: String,
    fields: Vec<(String, String)>,
    trailers: usize,
    body: Vec<u8>,
}

fn record(log: &Arc<Mutex<Vec<Seen>>>, ctx: &mut Context) {
    let r = ctx.req();
    let seen = Seen {
        method: r.method.as_str().to_owned(),
        target: r.target.clone(),
        raw_target: r.raw_target().to_owned(),
        fields: r
            .headers
            .iter()
            .map(|(n, v)| (n.to_owned(), v.to_owned()))
            .collect(),
        trailers: r.trailers.len(),
        body: r.body.clone(),
    };
    log.lock().unwrap().push(seen);
    ctx.text(200, "ok");
}

/// Feeds `reads` to a new virtual connection, corked around each read as the loop does.
/// Returns what went out.
fn run(app: Router, into_queue: bool, reads: &[&[u8]]) -> String {
    let mut cfg = HttpConfig::default();
    cfg.encode_into_send_queue = into_queue;
    let acceptor = serve_with(cfg, app);
    let addr = "127.0.0.1:8080".parse().unwrap();
    let inner = ConnInner::new_virtual(
        1,
        false,
        addr,
        addr,
        Arc::new(NullLink),
        Arc::new(Config::default()),
    );
    let c: Conn<_> = akio_core::fuzzing::wrap(inner);
    let mut s = acceptor.on_open(&c);
    let mut out = Vec::new();
    for r in reads {
        let i = c.inner();
        i.set_corked(true);
        s.on_data(&c, r);
        i.set_corked(false);
        i.drain_output(&mut |d| {
            out.extend_from_slice(d);
            d.len()
        })
        .expect("drain");
    }
    String::from_utf8(out).unwrap()
}

const FIRST: &[u8] = b"POST http://a.example/x?y=1 HTTP/1.1\r\nHost: b\r\nX-One: 1\r\n\
X-Two: 2\r\nX-Three: 3\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nT: t\r\n\r\n";
const SECOND: &[u8] = b"GET /second HTTP/1.1\r\nHost: c\r\n\r\n";
const THIRD: &[u8] = b"PUT /third HTTP/1.0\r\nContent-Length: 2\r\n\r\nzz";

fn expected() -> Vec<Seen> {
    let f = |v: &[(&str, &str)]| {
        v.iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect::<Vec<_>>()
    };
    vec![
        Seen {
            method: "POST".into(),
            target: "/x?y=1".into(),
            raw_target: "http://a.example/x?y=1".into(),
            // The target's authority replaces `Host` (RFC 9112 §3.2.2).
            fields: f(&[
                ("X-One", "1"),
                ("X-Two", "2"),
                ("X-Three", "3"),
                ("Transfer-Encoding", "chunked"),
                ("host", "a.example"),
            ]),
            trailers: 1,
            body: b"abc".to_vec(),
        },
        Seen {
            method: "GET".into(),
            target: "/second".into(),
            raw_target: "/second".into(),
            fields: f(&[("Host", "c")]),
            trailers: 0,
            body: Vec::new(),
        },
        Seen {
            method: "PUT".into(),
            target: "/third".into(),
            raw_target: "/third".into(),
            fields: f(&[("Content-Length", "2")]),
            trailers: 0,
            body: b"zz".to_vec(),
        },
    ]
}

#[test]
fn a_reused_request_keeps_nothing_of_the_last() {
    for into_queue in [false, true] {
        let log = Arc::new(Mutex::new(Vec::new()));
        let app = || {
            let l = log.clone();
            Router::new().fallback(move |ctx: &mut Context| record(&l, ctx))
        };
        // In one read, then one read each, then across two connections of the thread.
        let all = [FIRST, SECOND, THIRD].concat();
        let out = run(app(), into_queue, &[&all]);
        assert_eq!(out.matches("HTTP/1.1 200 OK\r\n").count(), 3, "{out}");
        let out = run(app(), into_queue, &[FIRST, SECOND, THIRD]);
        assert_eq!(out.matches("HTTP/1.1 200 OK\r\n").count(), 3, "{out}");
        run(app(), into_queue, &[FIRST]);
        run(app(), into_queue, &[SECOND, THIRD]);
        let want = expected();
        let seen = log.lock().unwrap();
        assert_eq!(seen.len(), 9);
        for (i, s) in seen.iter().enumerate() {
            assert_eq!(s, &want[i % 3], "request {i}, into_queue {into_queue}");
        }
    }
}

#[test]
fn plain_answers_match_built_ones() {
    // `Context::text` and `bytes` encode from their parts (ADR-242); a response built by hand
    // takes the old path. Both must put the same bytes on the wire, `Date` aside.
    let strip_date = |s: String| {
        s.split("\r\n")
            .filter(|l| !l.starts_with("Date: "))
            .collect::<Vec<_>>()
            .join("\r\n")
    };
    for into_queue in [false, true] {
        let plain = Router::new()
            .get("/t", |ctx: &mut Context| ctx.text(201, "hello"))
            .get("/b", |ctx: &mut Context| {
                ctx.bytes(200, "application/x-a", b"\x00\x01".to_vec());
            });
        let built = Router::new()
            .get("/t", |ctx: &mut Context| {
                ctx.respond(akio_http::message::Response::text(201, "hello"));
            })
            .get("/b", |ctx: &mut Context| {
                ctx.respond(akio_http::message::Response::with_body(
                    200,
                    "application/x-a",
                    b"\x00\x01".to_vec(),
                ));
            });
        let reqs: &[&[u8]] = &[
            b"GET /t HTTP/1.1\r\nHost: a\r\n\r\n",
            b"HEAD /t HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /b HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
            b"GET /t HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
        ];
        let a = strip_date(run(plain, into_queue, reqs));
        let b = strip_date(run(built, into_queue, reqs));
        assert_eq!(a, b);
        assert_eq!(a.matches("HTTP/1.1 ").count(), 4, "{a}");
        assert!(a.ends_with("Connection: close\r\n\r\nhello"), "{a}");
    }
}
