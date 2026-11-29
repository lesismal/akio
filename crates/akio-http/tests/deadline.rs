//! akit's A296 (ADR-195): a suspended or detached request under a deadline, answered by
//! whichever comes first, the code that finishes it or the deadline's callback.
#![allow(missing_docs)]
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use akio::{Backend, Config, Engine, Listener, UringConfig};
use akio_http::{
    Context, Deadline, Detached, Response, Router, Suspended,
    client::{Client, ClientRequest},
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

#[derive(Default)]
struct Kept {
    suspended: Vec<Deadline<Suspended>>,
    detached: Vec<Deadline<Detached>>,
}

fn app(kept: Arc<Mutex<Kept>>) -> Router {
    let k1 = kept.clone();
    let k2 = kept;
    Router::new()
        // The work never ends: the deadline answers.
        .get("/never", move |ctx: &mut Context| {
            let s = ctx.suspend().unwrap();
            let d = s.deadline(Duration::from_millis(50), |s| {
                s.resume(|ctx| ctx.text(503, "timed out"));
            });
            k1.lock().unwrap().suspended.push(d);
        })
        // The work ends first: the deadline is cancelled.
        .get("/fast", |ctx: &mut Context| {
            let s = ctx.suspend().unwrap();
            let d = s.deadline(Duration::from_secs(30), |s| {
                s.resume(|ctx| ctx.text(503, "timed out"));
            });
            std::thread::spawn(move || {
                let s = d.take().expect("before the deadline");
                s.resume(|ctx| ctx.text(200, "done"));
            });
        })
        .get("/detached", move |ctx: &mut Context| {
            let d = ctx.detach().unwrap();
            let d = d.deadline(Duration::from_millis(50), |d| {
                d.respond(Response::text(504, "late"));
            });
            k2.lock().unwrap().detached.push(d);
        })
}

#[test]
fn a_deadline_answers_a_request_its_work_did_not() {
    let kept = Arc::new(Mutex::new(Kept::default()));
    let e = Arc::new(
        Engine::builder()
            .config({
                let mut v = Config::default();
                v.shutdown_timeout = Duration::from_millis(500);
                v
            })
            .listen(
                Listener::tcp("127.0.0.1:0".parse().unwrap())
                    .backend(backend())
                    .threads(1)
                    .serve(serve(app(kept.clone()))),
            )
            .client_threads(1)
            .build()
            .unwrap(),
    );
    e.start().unwrap();
    let base = format!("http://{}", e.local_addrs()[0]);
    let c = Client::new(e.clone());

    let t = Instant::now();
    let r = c
        .send(ClientRequest::get(&format!("{base}/never")))
        .wait()
        .unwrap();
    assert_eq!((r.status, r.body.as_slice()), (503, &b"timed out"[..]));
    assert!(t.elapsed() >= Duration::from_millis(50));
    // The work's side finds the deadline passed.
    let d = kept.lock().unwrap().suspended.pop().unwrap();
    assert!(d.expired());
    assert!(d.take().is_none());

    for _ in 0..3 {
        let r = c
            .send(ClientRequest::get(&format!("{base}/fast")))
            .wait()
            .unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, &b"done"[..]));
    }

    let r = c
        .send(ClientRequest::get(&format!("{base}/detached")))
        .wait()
        .unwrap();
    assert_eq!((r.status, r.body.as_slice()), (504, &b"late"[..]));
    assert!(
        kept.lock()
            .unwrap()
            .detached
            .pop()
            .unwrap()
            .take()
            .is_none()
    );
    e.shutdown();
    e.wait();
}
