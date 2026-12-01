//! The user-space cost of one pipelined HTTP/1.1 request (HttpArena's `pipelined` profile: 16
//! requests per read) through the whole session: parse, route, handler, encode, queue. Drives a
//! connection of no kernel socket (a userspace stack's: its output is taken and dropped) the
//! way the loop drives one (corked around the read), so neither an engine, a scheduling nor a
//! system call is in the figure. Run with
//! `cargo test --release -p akio-http --test h1_user_path -- --ignored --nocapture`.
#![allow(missing_docs)]

use std::{sync::Arc, time::Instant};

use akio_core::{Acceptor, Config, Conn, ConnInner, Handler, LoopLink, Task};
use akio_http::{Context, HttpConfig, Router, serve_with};

const DEPTH: usize = 16;
const REQ: &[u8] = b"GET /pipeline HTTP/1.1\r\nHost: localhost:8080\r\nUser-Agent: bench\r\n\r\n";

struct NullLink;

impl LoopLink for NullLink {
    fn wake_conn(&self, _id: u64) {}
    fn close_conn(&self, _id: u64, _err: Option<std::io::Error>) {}
    fn post_task(&self, _id: u64, _task: Task) {}
}

fn ns_per_request(into_queue: bool, rounds: u32) -> f64 {
    let app = Router::new()
        .get("/json/:count", |ctx: &mut Context| ctx.text(200, "j"))
        .get("/baseline11", |ctx: &mut Context| ctx.text(200, "b"))
        .get("/pipeline", |ctx: &mut Context| ctx.text(200, "ok"))
        .get("/static/*path", |ctx: &mut Context| ctx.text(200, "s"));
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
    let read: Vec<u8> = REQ.repeat(DEPTH);
    let mut once = || {
        let i = c.inner();
        i.set_corked(true);
        s.on_data(&c, &read);
        i.set_corked(false);
        // The stack takes the read's answers (and drops them).
        i.drain_output(&mut |d| d.len()).expect("drain");
    };
    for _ in 0..rounds / 10 {
        once();
    }
    let t = Instant::now();
    for _ in 0..rounds {
        once();
    }
    let ns = t.elapsed().as_nanos() as f64 / f64::from(rounds) / DEPTH as f64;
    assert!(c.inner().is_open(), "the connection stayed open");
    ns
}

#[test]
#[ignore = "a benchmark: run with --ignored --nocapture"]
fn pipelined_user_path() {
    let rounds = std::env::var("H1_ROUNDS")
        .ok()
        .and_then(|r| r.parse().ok())
        .unwrap_or(100_000);
    // Alternating, so both see the same machine state.
    let (mut apart, mut into) = (f64::MAX, f64::MAX);
    for _ in 0..5 {
        apart = apart.min(ns_per_request(false, rounds));
        into = into.min(ns_per_request(true, rounds));
    }
    println!("pipelined: {apart:.1} ns per request (best of 5)");
    println!("pipelined, encoded into the send queue (ADR-223): {into:.1} ns per request");
}
