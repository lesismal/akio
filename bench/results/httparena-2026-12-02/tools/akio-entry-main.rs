//! HttpArena entry for akio (https://github.com/lesismal/akio).
//!
//! One akio `Engine` with a listener per port. The four TCP listeners share one group of I/O
//! threads, one per CPU the container may run on (ADR-130; `io_threads`, no `.threads(n)` per
//! listener, which would give each its own group); the QUIC listener has its own group, as every
//! UDP listener does. Memory (ADR-210): the image sets `MIMALLOC_ALLOW_THP=0`, so mimalloc does
//! not back its heap with transparent huge pages. Backend: the library default (ADR-220), unless
//! `AKIO_BACKEND` is `uring` or `epoll`. Responses are encoded into the send queue (ADR-223,
//! `HttpConfig::encode_into_send_queue`).
//!
//! * 8080: HTTP/1.1 (and HTTP/2 with prior knowledge, which akio-http detects by the preface),
//!   WebSocket echo on `/ws`, gRPC over h2c.
//! * 8082: h2c with prior knowledge (the same service).
//! * 8081: HTTP/1.1 over TLS 1.3 (ALPN `http/1.1`).
//! * 8443/tcp: HTTP/2 over TLS (ALPN `h2`, `http/1.1`), gRPC over TLS.
//! * 8443/udp: HTTP/3 over akio's own QUIC.
//!
//! The same `Router` answers every protocol.

use std::{sync::OnceLock, time::Duration};

use akio::{
    Backend, Engine, Listener,
    tls::{Certificate, PrivateKey, ServerConfig, Tls},
};
use akio_grpc::{GrpcServer, Status};
use akio_http::{
    Context, HttpConfig, Router, WsOptions,
    files::Files,
    message::Response,
    middleware::{Compress, compress},
    json, json_key, json_object, serve_with,
    ws::{MessageRef, WsHandler, WsSender},
};
use serde::Deserialize;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Deserialize, Clone)]
struct Rating {
    score: i64,
    count: i64,
}
json_object!(Rating { score, count });

#[derive(Deserialize, Clone)]
struct Item {
    id: i64,
    name: String,
    category: String,
    price: i64,
    quantity: i64,
    active: bool,
    tags: Vec<String>,
    rating: Rating,
}

static DATASET: OnceLock<Vec<Item>> = OnceLock::new();

fn load_dataset() -> Vec<Item> {
    let path = std::env::var("DATASET_PATH").unwrap_or_else(|_| "/data/dataset.json".into());
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn query_i64(ctx: &Context, name: &str) -> Option<i64> {
    ctx.req().query_param(name)?.trim().parse().ok()
}

/// `GET|POST /baseline11`, `GET /baseline2`: a + b from the query, plus the integer in the body
/// on POST.
fn baseline(ctx: &mut Context) {
    let mut sum = query_i64(ctx, "a").unwrap_or(0) + query_i64(ctx, "b").unwrap_or(0);
    if !ctx.body().is_empty() {
        if let Some(n) = std::str::from_utf8(ctx.body())
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
        {
            sum += n;
        }
    }
    let mut buf = itoa::Buffer::new();
    ctx.text(200, buf.format(sum));
}

fn pipeline(ctx: &mut Context) {
    ctx.text(200, "ok");
}

/// `GET /json/{count}?m=M`: the first `count` dataset items with `total = price * quantity * m`,
/// serialised per request with akio-http's JSON writer (ADR-221).
fn json_items(ctx: &mut Context) {
    let Some(count) = ctx.param("count").and_then(|c| c.parse::<usize>().ok()) else {
        ctx.respond(Response::new(400));
        return;
    };
    let m = query_i64(ctx, "m").unwrap_or(1);
    let data = DATASET.get().map(Vec::as_slice).unwrap_or(&[]);
    let count = count.min(data.len());
    let mut out = Vec::with_capacity(64 + count * 256);
    json::object(&mut out, |o| {
        o.field_with(json_key!("items"), |out| {
            json::array(out, |a| {
                for d in &data[..count] {
                    a.push_with(|out| {
                        json::object(out, |o| {
                            o.field(json_key!("id"), &d.id);
                            o.field(json_key!("name"), d.name.as_str());
                            o.field(json_key!("category"), d.category.as_str());
                            o.field(json_key!("price"), &d.price);
                            o.field(json_key!("quantity"), &d.quantity);
                            o.field(json_key!("active"), &d.active);
                            o.field(json_key!("tags"), &d.tags[..]);
                            o.field(json_key!("rating"), &d.rating);
                            o.field(json_key!("total"), &(d.price * d.quantity * m));
                        });
                    });
                }
            });
        });
        o.field(json_key!("count"), &count);
    });
    ctx.bytes(200, "application/json", out);
}

fn echo(ctx: &mut Context) {
    let body = ctx.body().to_vec();
    ctx.bytes(200, "application/octet-stream", body);
}

// ── /delay/{ms}: answered by a timer on the I/O loop that owns the connection ─────────────

/// `GET /delay/{ms}`: the reply waits `ms` milliseconds on a loop timer (`Context::after`), so
/// it is sent by the connection's own I/O thread: no lock, no timer thread, no wakeup.
fn delay(ctx: &mut Context) {
    let Some(ms) = ctx.param("ms").and_then(|m| m.parse::<u64>().ok()) else {
        ctx.respond(Response::new(400));
        return;
    };
    let mut buf = itoa::Buffer::new();
    let body = buf.format(ms).to_owned();
    if ms == 0 {
        ctx.text(200, body);
        return;
    }
    ctx.after(Duration::from_millis(ms), move |d| {
        d.respond(Response::text(200, body))
    });
}

// ── WebSocket echo ───────────────────────────────────────────────────────────────────────────

struct Echo;

impl WsHandler for Echo {
    fn on_message_ref(&mut self, ws: &WsSender, msg: MessageRef<'_>) {
        let _ = match msg {
            MessageRef::Text(t) => ws.send_text(t),
            MessageRef::Binary(b) => ws.send_binary(b),
        };
    }
}

// ── gRPC: benchmark.BenchmarkService/GetSum ──────────────────────────────────────────────────

/// Reads a base-128 varint at `*i`.
fn varint(b: &[u8], i: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *b.get(*i)?;
        *i += 1;
        v |= u64::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return Some(v);
        }
    }
    None
}

/// `SumRequest { int32 a = 1; int32 b = 2; }` -> a + b. Unknown fields are skipped.
fn decode_sum(b: &[u8]) -> Option<i32> {
    let (mut i, mut a, mut c) = (0, 0i32, 0i32);
    while i < b.len() {
        let key = varint(b, &mut i)?;
        match (key >> 3, key & 7) {
            (1, 0) => a = varint(b, &mut i)? as i32,
            (2, 0) => c = varint(b, &mut i)? as i32,
            (_, 0) => {
                varint(b, &mut i)?;
            }
            (_, 1) => i += 8,
            (_, 5) => i += 4,
            (_, 2) => {
                let n = varint(b, &mut i)? as usize;
                i = i.checked_add(n)?;
            }
            _ => return None,
        }
    }
    (i == b.len()).then_some(a.wrapping_add(c))
}

/// `SumReply { int32 result = 1; }`; proto3 leaves a zero out.
fn encode_reply(v: i32, out: &mut Vec<u8>) {
    if v == 0 {
        return;
    }
    out.push(0x08);
    let mut x = v as i64 as u64; // negative int32 is a 10-byte varint
    while x >= 0x80 {
        out.push((x as u8) | 0x80);
        x >>= 7;
    }
    out.push(x as u8);
}

fn grpc() -> GrpcServer {
    GrpcServer::new().unary("/benchmark.BenchmarkService/GetSum", |_md, req, sink| {
        match decode_sum(&req) {
            Some(sum) => {
                let mut out = Vec::with_capacity(11);
                encode_reply(sum, &mut out);
                sink.send(&out);
                sink.finish(Status::ok());
            }
            None => sink.finish(Status::new(akio_grpc::Code::InvalidArgument, "bad SumRequest")),
        }
    })
}

fn router() -> Router {
    let ws = WsOptions::default();
    // The compress layer wraps only the routes registered before it: the JSON route.
    Router::new()
        .get("/json/:count", json_items)
        .layer(compress({
            let mut c = Compress::default();
            c.level = 1;
            c.min_bytes = 200;
            c
        }))
        .get("/baseline11", baseline)
        .post("/baseline11", baseline)
        .get("/baseline2", baseline)
        .get("/pipeline", pipeline)
        .post("/echo", echo)
        .get("/delay/:ms", delay)
        .get("/ws", move |ctx: &mut Context| {
            ctx.upgrade_websocket(Echo, &ws);
        })
        .get(
            "/static/*path",
            Files::new("/data/static").max_cached_bytes(1 << 20).watch(true),
        )
        .post("/benchmark.BenchmarkService/GetSum", grpc())
}

fn load_tls() -> Option<(Vec<Certificate>, PrivateKey)> {
    let cert = std::fs::read("/certs/server.crt").ok()?;
    let key = std::fs::read("/certs/server.key").ok()?;
    Some((Certificate::from_pem(&cert).ok()?, PrivateKey::from_pem(&key).ok()?))
}

fn main() -> std::io::Result<()> {
    let _ = DATASET.set(load_dataset());
    let threads = std::env::var("AKIO_THREADS")
        .ok()
        .and_then(|t| t.parse().ok())
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()));
    // The library's default backend (ADR-220: io_uring for event loops on Linux, falling back to
    // epoll on its own; work stealing runs on epoll), unless `AKIO_BACKEND` names one.
    let backend = |l: Listener| match std::env::var("AKIO_BACKEND").as_deref() {
        Ok("uring") => l.backend(Backend::IoUring(Default::default())),
        Ok("epoll") => l.backend(Backend::Epoll),
        _ => l,
    };
    let mut cfg = HttpConfig::default();
    cfg.max_body_bytes = 32 << 20;
    // Many small responses per read (pipelined requests): encode them straight into the
    // connection's send queue (ADR-223).
    cfg.encode_into_send_queue = true;
    let any = |port: u16| std::net::SocketAddr::from(([0, 0, 0, 0], port));

    let mut b = Engine::builder().io_threads(threads);
    for port in [8080, 8082] {
        b = b.listen(
            backend(Listener::tcp(any(port)))
                .serve(serve_with(cfg.clone(), router())),
        );
    }
    if let Some((certs, key)) = load_tls() {
        let h1 = ServerConfig::builder(certs.clone(), key.clone())
            .alpn(["http/1.1"])
            .build()?;
        b = b.listen(
            backend(Listener::tcp(any(8081)))
                .serve(Tls::server(h1, serve_with(cfg.clone(), router()))),
        );
        let h2 = ServerConfig::builder(certs.clone(), key.clone())
            .alpn(["h2", "http/1.1"])
            .build()?;
        b = b.listen(
            backend(Listener::tcp(any(8443)))
                .serve(Tls::server(h2, serve_with(cfg.clone(), router()))),
        );
        let quic = akio_h3::server_config(certs, key)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        b = b.listen(
            Listener::udp(any(8443))
                .threads(threads)
                .serve(akio_h3::serve(quic, router())),
        );
    }
    let engine = b.build()?;
    engine.run()
}
