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
  - owners, and the ACL properties;
  - principal resources and groups (`directory`), and RFC 3744's reports.
- All of RFC 3253 (DeltaV): version control and automatic versions on `PUT`, version histories,
  workspaces, `UPDATE`, `LABEL`, working resources, `MERGE`, baselines, activities, and
  version-controlled collections. These resources live under `<prefix>/.webdav/`.
- RFC 5323 `SEARCH` with `DAV:basicsearch` and its query schema, and RFC 4331 quota
  properties.
- `persist(dir)` keeps locks, dead properties, ACLs, owners and versions across restarts.
- Storage is the `FileSystem` trait. `LocalFs` serves a directory and refuses symbolic links
  that lead out of it. `MemFs` is an in-memory tree with an optional capacity. Request paths are
  normalized, and a `..` that would leave the tree answers 403.
- Requests on unrelated parts of the tree run at once (region locks).
- For a gateway's handler (ADR-232): `pool` (a bounded pool, 503 with `Retry-After` past a
  wait), `read_only`, `hide`, `listing`, `max_xml_bytes`, `max_propfind_responses`,
  `extensions(false)` for RFC 4918 alone, `principal` (locks belong to their user), `on_put`,
  a `LockSystem` of your own or a bounded `MemLocks`, and `state`/`with_state` to share locks,
  properties and holds with another server on the same tree.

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

`LOCK` with `Depth: 1` is refused (400), as RFC 4918 requires. Not supported: DeltaV fork
control, subactivities, and merging contents. Design: ADR-212, ADR-213, ADR-214, ADR-232.
