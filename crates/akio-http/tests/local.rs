//! akit's A306 (ADR-194): a request made in process, answered by a `Service` through
//! `serve_local`: answered at once, detached and answered from another thread, not answered,
//! streamed, a streamed request body, the logical pool.
#![allow(missing_docs)]

use std::net::SocketAddr;
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use akio_http::{
    BodyEvent, Context, Headers, Method, Request, Response, Router, Streaming, serve_local,
    serve_local_with,
};

fn app() -> Router {
    Router::new()
        .get("/hello/:name", |ctx: &mut Context| {
            let who = ctx.param("name").unwrap_or("").to_owned();
            let q = ctx.req().query_param("x").unwrap_or("").to_owned();
            let peer = ctx.req().peer;
            let auth = ctx
                .req()
                .headers
                .get("authorization")
                .unwrap_or("")
                .to_owned();
            assert!(ctx.connection().is_none());
            ctx.text(200, format!("hi {who} x={q} peer={peer} auth={auth}"));
        })
        .post("/echo", |ctx: &mut Context| {
            let b = ctx.body().to_vec();
            ctx.respond(Response::with_body(201, "application/octet-stream", b));
        })
        .get("/later", |ctx: &mut Context| {
            let d = ctx.detach().unwrap();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(20));
                d.respond(Response::text(202, "later"));
            });
        })
        .get("/dropped", |ctx: &mut Context| {
            let d = ctx.detach().unwrap();
            drop(d);
        })
        .get("/silent", |_ctx: &mut Context| {})
        .get("/stream", |ctx: &mut Context| {
            let s = ctx.stream_response(200, Headers::new()).unwrap();
            s.write(b"one ").unwrap();
            s.write(b"two").unwrap();
            let mut t = Headers::new();
            t.append("x-done", "yes");
            s.finish_with_trailers(t);
        })
        .get("/pool", |ctx: &mut Context| {
            let queued = ctx.detach_to_pool(|d| d.respond(Response::text(200, "pooled")));
            let _ = queued;
        })
}

fn call(svc: &Router, req: Request) -> Response {
    let (tx, rx) = channel();
    serve_local(svc, req, move |r| tx.send(r).unwrap());
    once(&rx)
}

fn once(rx: &Receiver<Response>) -> Response {
    let r = rx.recv_timeout(Duration::from_secs(10)).expect("no reply");
    // Exactly once.
    assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
    r
}

#[test]
fn a_request_made_in_process_is_answered_by_the_service() {
    let svc = app();
    let mut req = Request::new(Method::Get, "/hello/bob?x=1");
    req.headers.append("Authorization", "Bearer t");
    req.peer = "10.0.0.7:4000".parse::<SocketAddr>().unwrap();
    let r = call(&svc, req);
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"hi bob x=1 peer=10.0.0.7:4000 auth=Bearer t");

    let mut req = Request::new(Method::Post, "/echo");
    req.body = b"payload".to_vec();
    let r = call(&svc, req);
    assert_eq!((r.status, r.body.as_slice()), (201, &b"payload"[..]));

    let r = call(&svc, Request::new(Method::Get, "/nowhere"));
    assert_eq!(r.status, 404);
}

#[test]
fn detached_unanswered_and_streamed_responses() {
    let svc = app();
    let r = call(&svc, Request::new(Method::Get, "/later"));
    assert_eq!((r.status, r.body.as_slice()), (202, &b"later"[..]));
    let r = call(&svc, Request::new(Method::Get, "/silent"));
    assert_eq!(r.status, 500);
    let r = call(&svc, Request::new(Method::Get, "/dropped"));
    assert_eq!(r.status, 500);
    let r = call(&svc, Request::new(Method::Get, "/stream"));
    assert_eq!((r.status, r.body.as_slice()), (200, &b"one two"[..]));
    assert_eq!(r.trailers.unwrap().get("x-done"), Some("yes"));
}

#[test]
fn a_streamed_request_body_comes_as_one_chunk() {
    let got = Arc::new(Mutex::new(Vec::new()));
    let g = got.clone();
    let svc = Streaming(move |ctx: &mut Context| {
        let g = g.clone();
        ctx.on_body(move |ctx, ev| match ev {
            BodyEvent::Chunk(c) => g.lock().unwrap().push(c.to_vec()),
            BodyEvent::End(_) => ctx.text(200, "done"),
            _ => {}
        });
    });
    let mut req = Request::new(Method::Put, "/up");
    req.body = b"abc".to_vec();
    let (tx, rx) = channel();
    serve_local(&svc, req, move |r| tx.send(r).unwrap());
    let r = once(&rx);
    assert_eq!((r.status, r.body.as_slice()), (200, &b"done"[..]));
    assert_eq!(*got.lock().unwrap(), vec![b"abc".to_vec()]);
}

#[test]
fn detach_to_pool_needs_a_pool() {
    let svc = app();
    let r = call(&svc, Request::new(Method::Get, "/pool"));
    assert_eq!(r.status, 503);
    let (tx, rx) = channel();
    serve_local_with(
        &svc,
        Request::new(Method::Get, "/pool"),
        Some(Arc::new(|job: akio_core::Job| {
            std::thread::spawn(job);
            Ok(())
        })),
        move |r| tx.send(r).unwrap(),
    );
    let r = once(&rx);
    assert_eq!((r.status, r.body.as_slice()), (200, &b"pooled"[..]));
}
