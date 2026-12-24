# akio

English | [简体中文](README.zh-CN.md)

`akio` is an event-driven network library for Rust, the Rust counterpart of the Go library
[fib](https://github.com/lesismal/fib). A connection's callbacks run one at a time: by default on
whichever work-stealing worker is free (epoll/kqueue), or inline on the connection's own I/O
thread with thread-per-core event loops (chosen per listener, and always on io_uring), a cloneable `Conn` handle can be used from any thread, blocking work goes to an explicit
logical pool, and each listener picks its own backend (epoll/kqueue or io_uring) with optional
eBPF steering. There is no async runtime. (Formerly named *flash*, then *only*; renamed before 1.0.0, see
[CHANGELOG.md](CHANGELOG.md).)

**Documentation:** [the `akio` book](https://lesismal.github.io/akio/en/) ·
[architecture](docs/architecture.md) · [migration from fib, tokio, hyper/axum](https://lesismal.github.io/akio/en/migration/from-fib.html) ·
API reference: `cargo doc --workspace --no-deps --open`

## Features

| Area | What is there |
|---|---|
| Engine | per-listener backends: epoll (Linux), kqueue (macOS), io_uring (Linux 5.19+, falls back to epoll); work-stealing workers (the default on epoll/kqueue) or thread-per-core I/O threads; `SO_REUSEPORT` accept distribution; eBPF/classic-BPF steering (`Accel::Ebpf`) and an in-kernel sockmap relay |
| Connections | `Conn` is `Clone + Send + Sync`; non-blocking `send` from any thread with direct writes, corking, `writev`, `sendfile`; backpressure (watermarks, `hold_reads`, `on_drain`, `max_queued_bytes`); idle timeouts; async dial; graceful shutdown |
| Blocking work | adaptive bounded logical pool, `Conn::spawn_blocking` with completions back on the I/O thread, ordered response slots, slow-callback detection |
| UDP | one `Conn` per peer, or connectionless batches to a `DatagramsHandler` (no peer table), `recvmmsg`/`sendmmsg`, UDP GSO/GRO, peer caps, UDP dial, multicast groups on a shared port (IPv6 groups joined per interface: `Engine::bind_udp_multicast_on`) |
| TLS | in-house TLS 1.3 / 1.2 (`akio-tls`, no third-party code) as a connection transport: server and client, ALPN, SNI, client certificates, resumption |
| HTTP | HTTP/1.1 and HTTP/2 (h2spec 147/147) on one port, pipelining, streaming both ways, Router (static/regexp/param/wildcard), 9 middlewares, static files with `sendfile`, HTTP/1 and HTTP/2 clients |
| WebSocket | server and client, permessage-deflate, Autobahn 100% (server and client) |
| WebDAV | akio-webdav: an RFC 4918 server (classes 1 and 2) over a local directory, an in-memory tree or your own `FileSystem`, with streamed uploads, RFC 3744 access control with principals and groups, all of RFC 3253 (workspaces, baselines, activities, merge), RFC 5323 SEARCH, quotas and state kept across restarts |
| HTTP/3 and QUIC | own QUIC v1 (RFC 9000/9001/9002, datagrams, migration, Retry, key updates, GSO), HTTP/3 serving the same `Router` (QPACK dynamic table, WebSocket over HTTP/3, streamed request bodies), H3 client with streamed uploads and responses; interop with quic-go, fib, curl (ngtcp2, OpenSSL) |
| RPC | gRPC (unary and streaming, interop with grpc-go), arpc (wire-compatible with lesismal/arpc and fib) |
| Proxies | SOCKS5/4/4a (username/password or GSS-API authentication), HTTP CONNECT, port sharing by first-byte sniffing (akio-mux) |
| KCP | wire-compatible with skywind3000/kcp and kcp-go (FEC, crypts) |
| BitTorrent | trackers (HTTP/UDP, client and server), peer wire with MSE, Fast extension, metadata exchange and PEX, uTP (LEDBAT), mainline DHT, a client; interop with libtorrent and aria2 |
| Streaming media | akio-media: one stream hub (GOP cache, slow-player dropping, auth hooks, stats) behind RTMP (digest handshake, Enhanced RTMP H.265/Opus), RTSP server (TCP and UDP, record and play), SRT live (ARQ, TSBPD, AES encryption, caller push/pull), HTTP-FLV, WS-FLV, HLS (MPEG-TS or fMP4, LL-HLS parts, blocking reload; VOD cut from MP4 files at keyframes) and WHIP/WHEP with WebRTC media, plus RTMP and RTSP clients for relaying; interop-tested with ffmpeg, mediamtx and pion |
| WebRTC, STUN, TURN | In-house sans-io WebRTC with no third-party dependencies (ICE-lite server and full ICE agent, DTLS-SRTP, SCTP data channels, RTP/RTCP media with NACK/RTX, TWCC and bandwidth estimation); STUN and TURN servers; interop with pion, fib, Chrome and coturn |
| Operations | Prometheus metrics, connection table, slow-callback records, JSON debug endpoint, structured logs via `log`, hot reload of runtime settings |

Measured performance (one machine, see the caveats): [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Quick start

```toml
[dependencies]
akio-rs = "1"
```

The published package is `akio-rs`; its library crate is `akio`.

```rust
use akio::{Conn, Engine, Handler, Listener, fn_acceptor};

struct Echo;

impl Handler for Echo {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        let _ = c.send(data); // non-blocking, inline on the I/O thread
    }
}

fn main() -> std::io::Result<()> {
    let engine = Engine::builder()
        .listen(Listener::tcp("127.0.0.1:7000".parse().unwrap())
            .serve(fn_acceptor(|_c: &Conn<Echo>| Echo)))
        .build()?;
    engine.run()
}
```

More: `cargo run -p akio-rs --example guide-basics`, `cargo run -p akio-http --example hello`,
and the other `guide-*` examples listed in the book's
[Getting started](https://lesismal.github.io/akio/en/getting-started.html).

## Status

Milestones M0–M12 are complete (core engine, epoll/kqueue/io_uring, TLS, HTTP/1–3, WebSocket,
gRPC, arpc, proxies, KCP, eBPF, DPDK, observability, chaos tests, streaming media, WebRTC/TURN,
BitTorrent, WebDAV, WebAssembly, and zero third-party dependencies). Linux is the first-class
platform; macOS is for development; Windows is not supported. Plan and progress:
[docs/ROADMAP.md](docs/ROADMAP.md), [docs/DEV-PLAN.md](docs/DEV-PLAN.md), design decisions in
[docs/adr](docs/adr/README.md).

The current version is `1.0.0`. `akio` follows semver as described in
[docs/api-stability.md](docs/api-stability.md) (covered crates, MSRV 1.88, platform tiers) and
[docs/deprecation.md](docs/deprecation.md); changes are listed in [CHANGELOG.md](CHANGELOG.md).

## Building the docs

```console
$ cargo install mdbook --locked --version 0.4.52
$ book/build.sh          # checks and compiles every snippet, builds target/book/{en,zh-CN}
```

See [book/README.md](book/README.md).

## License

MIT
