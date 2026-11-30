//! `cargo run -p akio-webdav --example webdav-serve -- [DIR] [ADDR] [STATE]`: serves DIR
//! (default `-`, an in-memory tree) over WebDAV at ADDR (default 127.0.0.1:8080), keeping
//! locks, properties, ACLs and versions in STATE when given. Then, say,
//! `curl -X PROPFIND -H 'Depth: 1' http://127.0.0.1:8080/`, or mount it in a file manager.

use akio::{Engine, Listener};
use akio_http::serve;
use akio_webdav::{LocalFs, MemFs, WebDav};

fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let mut dav = match args.next().filter(|d| d != "-") {
        Some(dir) => WebDav::new(LocalFs::new(dir)?),
        None => WebDav::new(MemFs::new()),
    };
    let addr = args.next().unwrap_or_else(|| "127.0.0.1:8080".to_owned());
    if let Some(state) = args.next() {
        dav = dav.persist(state)?;
    }
    let engine = Engine::builder()
        .listen(Listener::tcp(addr.parse().map_err(std::io::Error::other)?).serve(serve(dav)))
        .build()?;
    println!("webdav on {:?}", engine.local_addrs());
    engine.run()
}
