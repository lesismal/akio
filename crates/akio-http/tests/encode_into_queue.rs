//! `HttpConfig::encode_into_send_queue` (ADR-223) changes where a response is encoded, not what
//! goes out: the same pipelined reads give the same bytes, in the same order, with it on and off,
//! whatever the responses (closing, bodyless, HEAD, large, odd status, a line break in a field
//! value, a response sent later from another thread).
#![allow(missing_docs)]

use std::sync::{Arc, Mutex};

use akio_core::{Acceptor, Config, Conn, ConnInner, Handler, LoopLink, Task};
use akio_http::{Context, Detached, HttpConfig, Response, Router, serve_with};

struct NullLink;

impl LoopLink for NullLink {
    fn wake_conn(&self, _id: u64) {}
    fn close_conn(&self, _id: u64, _err: Option<std::io::Error>) {}
    fn post_task(&self, _id: u64, _task: Task) {}
}

fn router(later: Arc<Mutex<Vec<Detached>>>) -> Router {
    Router::new()
        .get("/ok", |ctx: &mut Context| ctx.text(200, "ok"))
        .get("/big", |ctx: &mut Context| {
            ctx.text(200, "b".repeat(20_000));
        })
        .get("/none", |ctx: &mut Context| ctx.respond(Response::new(204)))
        .get("/odd", |ctx: &mut Context| ctx.text(299, "odd"))
        .get("/field", |ctx: &mut Context| {
            let mut r = Response::text(200, "f");
            r.headers.set("X-Note", "a\r\nInjected: 1");
            ctx.respond(r);
        })
        .get("/later", move |ctx: &mut Context| {
            if let Some(d) = ctx.detach() {
                later.lock().unwrap().push(d);
            }
        })
        .get("/close", |ctx: &mut Context| {
            let mut r = Response::text(200, "bye");
            r.headers.set("Connection", "close");
            ctx.respond(r);
        })
}

/// Everything the server writes for `reads` (each one read, corked as the loop does), with
/// every detached request answered from another thread after the read that brought it; the
/// `Date` fields' values are blanked.
fn run(into_queue: bool, reads: &[&[u8]]) -> Vec<u8> {
    let later = Arc::new(Mutex::new(Vec::new()));
    let mut cfg = HttpConfig::default();
    cfg.encode_into_send_queue = into_queue;
    let acceptor = serve_with(cfg, router(later.clone()));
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
    let mut drain = |c: &Conn<_>| {
        c.inner()
            .drain_output(&mut |d| {
                out.extend_from_slice(d);
                d.len()
            })
            .expect("drain");
    };
    for r in reads {
        let i = c.inner();
        i.set_corked(true);
        s.on_data(&c, r);
        i.set_corked(false);
        drain(&c);
        let ds: Vec<Detached> = std::mem::take(&mut *later.lock().unwrap());
        std::thread::scope(|sc| {
            for d in ds {
                sc.spawn(move || d.respond(Response::text(200, "later")));
            }
        });
        drain(&c);
    }
    blank_dates(&out)
}

fn blank_dates(b: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i..].starts_with(b"Date: ") {
            let end = b[i..]
                .windows(2)
                .position(|w| w == b"\r\n")
                .map_or(b.len(), |e| i + e);
            v.extend_from_slice(b"Date: -");
            i = end;
        } else {
            v.push(b[i]);
            i += 1;
        }
    }
    v
}

fn get(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").into_bytes()
}

#[test]
fn the_same_bytes_with_it_on_and_off() {
    let one = |ps: &[&str]| ps.iter().flat_map(|p| get(p)).collect::<Vec<u8>>();
    let head = b"HEAD /ok HTTP/1.1\r\nHost: x\r\n\r\n".to_vec();
    let http10 = b"GET /ok HTTP/1.0\r\nConnection: keep-alive\r\n\r\n".to_vec();
    let mut mixed = one(&["/ok", "/big", "/none", "/odd", "/field"]);
    mixed.extend_from_slice(&head);
    mixed.extend_from_slice(&http10);
    mixed.extend(one(&["/ok", "/later", "/ok", "/ok"]));
    let sixteen = one(&["/ok"; 16]);
    let single = get("/ok");
    let closing = one(&["/ok", "/close", "/ok"]);
    let reads: Vec<&[u8]> = vec![&single, &sixteen, &mixed, &single, &sixteen, &closing];
    let off = run(false, &reads);
    let on = run(true, &reads);
    assert!(
        off.windows(5).filter(|w| w == b"later").count() == 1,
        "the detached request was answered"
    );
    assert!(off.ends_with(b"bye"), "nothing after the closing response");
    assert_eq!(
        String::from_utf8_lossy(&on),
        String::from_utf8_lossy(&off),
        "the same bytes"
    );
}
