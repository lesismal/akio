# akio-webdav

[中文](README.zh-CN.md)

A WebDAV server for [`akio`](https://github.com/lesismal/akio), on akio-http, over a storage you
choose.

- `WebDav` is an `akio_http::Service`. Serve it alone (`serve(dav)`) or under a router with
  `prefix("/dav")`.
- RFC 4918, classes 1 and 2:
  - `OPTIONS`, `GET`/`HEAD` (conditional; single and multiple byte ranges);
  - `PUT`, streamed into the file system and replacing the file whole at the end;
  - `DELETE`, `MKCOL`, `COPY`/`MOVE`;
  - `PROPFIND` and `PROPPATCH`;
  - `LOCK`/`UNLOCK` (exclusive and shared write locks and the `If` header).
- RFC 3744 access control:
  - `basic_auth` or `authenticate` names the user;
  - ACLs come from the `ACL` method, `set_acl` and `default_acl`, and are inherited down the
    tree;
  - owners, and the ACL properties.
- RFC 3253's core versioning:
  - `VERSION-CONTROL`, `CHECKOUT`, `CHECKIN`, `UNCHECKOUT`;
  - automatic versions on `PUT`;
  - the `DAV:version-tree` report, and versions at `?version=N`.
- RFC 5323 `SEARCH` with `DAV:basicsearch`, and RFC 4331 quota properties.
- `persist(dir)` keeps locks, dead properties, ACLs, owners and versions across restarts.
- Storage is the `FileSystem` trait. `LocalFs` serves a directory and refuses symbolic links
  that lead out of it. `MemFs` is an in-memory tree with an optional capacity. Request paths are
  normalized, and a `..` that would leave the tree answers 403.
- Requests on unrelated parts of the tree run at once (region locks).

```rust,no_run
use akio::{Engine, Listener};
use akio_http::serve;
use akio_webdav::{Ace, LocalFs, Principal, Privilege, WebDav};

let dav = WebDav::new(LocalFs::new("/srv/dav")?)
    .basic_auth("files", |user, pass| user == "ann" && pass == "secret")
    .default_acl(vec![Ace::grant(Principal::Authenticated, &[Privilege::All])])
    .persist("/var/lib/dav-state")?;
let engine = Engine::builder()
    .listen(Listener::tcp("127.0.0.1:8080".parse().unwrap()).serve(serve(dav)))
    .build()?;
engine.run()?;
# Ok::<(), std::io::Error>(())
```

`cargo run -p akio-webdav --example webdav-serve -- DIR ADDR STATE` serves a directory.

Not supported: principal resources, RFC 3253 beyond its core (workspaces, baselines, labels),
and SEARCH schema discovery. Design: ADR-212, ADR-213.
