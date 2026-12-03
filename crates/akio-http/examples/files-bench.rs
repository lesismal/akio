//! Server for the static file benchmarks (ADR-236; fit's I229 measured the same way):
//!
//! `files-bench <addr> <threads> <epoll|uring> <root>`
//!
//! Serves `<root>` with [`Files`] at `/`, on `<threads>` event loops. `AKIO_BENCH_MAX_CACHE` and
//! `AKIO_BENCH_MAX_CACHED` set `Files::max_cache_bytes` and `Files::max_cached_bytes` (bytes;
//! the defaults otherwise).

use akio::{Backend, Engine, Listener, Scheduling};
use akio_http::{HttpConfig, Router, files::Files, serve_with};

fn main() -> std::io::Result<()> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() < 4 {
        eprintln!("usage: files-bench <addr> <threads> <epoll|uring> <root>");
        std::process::exit(2);
    }
    let addr: std::net::SocketAddr = a[0].parse().expect("address");
    let threads: usize = a[1].parse().expect("threads");
    let backend = match a[2].as_str() {
        "uring" => Backend::IoUring(Default::default()),
        _ => Backend::Epoll,
    };
    let env = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u64>().ok());
    let mut files = Files::new(&a[3]);
    if let Some(n) = env("AKIO_BENCH_MAX_CACHE") {
        files = files.max_cache_bytes(n);
    }
    if let Some(n) = env("AKIO_BENCH_MAX_CACHED") {
        files = files.max_cached_bytes(n);
    }
    let app = Router::new().get("/*path", files);
    let l = Listener::tcp(addr)
        .backend(backend)
        .scheduling(Scheduling::EventLoops)
        .threads(threads)
        .serve(serve_with(HttpConfig::default(), app));
    let engine = Engine::builder().listen(l).build()?;
    println!("listening on {:?}", engine.local_addrs());
    engine.run()
}
