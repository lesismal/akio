//! HTTP server for the M15-T42 benchmark: `http-target-server <addr> <threads> <epoll|uring>`
//! serves `GET /plaintext` (`Hello, World!`) over HTTP/1.1 and HTTP/2 (prior knowledge / h2c).
//! Uses only API that existed before A200, so the same file builds on base, feat and cur.
#![allow(missing_docs)]

use std::io::Write;

use akio::{Backend, Engine, Listener};
use akio_http::{Context, Router, serve};

fn main() -> std::io::Result<()> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let addr = a
        .first()
        .cloned()
        .unwrap_or_else(|| "127.0.0.1:8080".to_string())
        .parse()
        .expect("addr");
    let threads: usize = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(4);
    let backend = match a.get(2).map(String::as_str) {
        Some("uring") => Backend::IoUring(Default::default()),
        _ => Backend::Epoll,
    };
    let app = Router::new().get("/plaintext", |ctx: &mut Context| {
        ctx.text(200, "Hello, World!");
    });
    let e = Engine::builder()
        .listen(
            Listener::tcp(addr)
                .backend(backend)
                .threads(threads)
                .serve(serve(app)),
        )
        .build()?;
    println!("http-target-server on {:?}", e.local_addrs());
    let _ = std::io::stdout().flush();
    e.run()
}
