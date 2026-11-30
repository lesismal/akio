# akio-webdav

[中文](README.zh-CN.md)

A WebDAV server (RFC 4918, classes 1 and 2) for [`akio`](https://github.com/lesismal/akio), on
akio-http, over a storage you choose.

- `WebDav` is an `akio_http::Service`. Serve it alone (`serve(dav)`) or under a router with
  `prefix("/dav")`.
- Methods:
  - `OPTIONS` (`DAV: 1, 2`);
  - `GET`/`HEAD` (conditional, single byte ranges), `PUT`, `DELETE`, `MKCOL`;
  - `COPY`/`MOVE` (`Destination`, `Overwrite`, `Depth`);
  - `PROPFIND` (depth 0, 1 or infinity; `allprop`, `propname`, `prop`);
  - `PROPPATCH` (dead properties, applied all or none);
  - `LOCK`/`UNLOCK` (exclusive and shared write locks, tokens, timeouts, refresh, the `If`
    header).
- Storage: the `FileSystem` trait (nine single-resource calls). `LocalFs` serves a directory
  and refuses symbolic links that lead out of it. `MemFs` is an in-memory tree with an optional
  capacity.
- Request paths are percent-decoded and normalized (`DavPath`); a `..` that would leave the tree
  answers 403.

```rust,no_run
use akio::{Engine, Listener};
use akio_http::serve;
use akio_webdav::{LocalFs, WebDav};

let dav = WebDav::new(LocalFs::new("/srv/dav")?);
let engine = Engine::builder()
    .listen(Listener::tcp("127.0.0.1:8080".parse().unwrap()).serve(serve(dav)))
    .build()?;
engine.run()?;
# Ok::<(), std::io::Error>(())
```

`cargo run -p akio-webdav --example webdav-serve -- DIR` serves a directory on port 8080.

Locks and dead properties are kept in memory for the life of the `WebDav` value. Request bodies
are buffered, so `HttpConfig::max_body_bytes` bounds a `PUT`. Not supported: multiple ranges,
ACL, versioning, quotas, `SEARCH`. Design: ADR-212.
