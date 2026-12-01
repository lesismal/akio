# ADR-212: WebDAV server (akio-webdav)

English | [简体中文](212-webdav.zh-CN.md)

Status: accepted (2026-12-01). The limits under Consequences are lifted by ADR-213.

## Context

WebDAV (RFC 4918) lets file managers (Finder, Windows Explorer, GNOME Files), sync clients
(rclone, Cyberduck) and office suites read and write a remote tree over HTTP. It adds methods
(`PROPFIND`, `PROPPATCH`, `MKCOL`, `COPY`, `MOVE`, `LOCK`, `UNLOCK`), headers (`Depth`,
`Destination`, `Overwrite`, `If`, `Lock-Token`, `Timeout`) and XML bodies to HTTP. akio-http
serves any `Service` and keeps extension methods as `Method::Other`, but nothing in akio spoke
the protocol.

Writing the first test showed a bug in akio-http: with HTTP/2 enabled (the default), the
server sniffs the first bytes of a connection for the HTTP/2 preface. Once 24 bytes had arrived
that were neither the preface nor the start of one of RFC 9110's nine methods, it answered
`GOAWAY` and closed. A connection that opened with `PROPFIND` or `MKCOL` was refused.

## Decision

**akio-http.** The sniff takes any request line that starts with a method token (RFC 9110's
`tchar`) followed by a space within the first 24 bytes as HTTP/1. Bytes that are not a request
line still get the `GOAWAY`. A server of HTTP/2 alone (`http1: false`) is unchanged.

**akio-webdav**, a new crate on akio-http:

- `WebDav` is a `Service`. Its storage is a `FileSystem` trait of nine single-resource
  operations: `metadata`, `read_dir`, `read`, `write`, `create_dir`, `remove_file`,
  `remove_dir`, `rename`, and `copy_file`, which has a default. The server builds the recursive
  operations (a collection's `DELETE` and `COPY`) from these and checks parents itself. Two
  implementations ship: `LocalFs` (a directory) and `MemFs` (a tree in memory, with an optional
  capacity that makes 507 testable).
- Each request runs on the engine's logical pool (`detach_to_pool`), since the file system
  blocks. Without a pool (`serve_local` without one) it runs on the caller's thread, and
  `WebDav::handle(&Request)` answers on any thread. A request's checks and its changes run as
  one step: a `RwLock`, exclusive for the eight methods that change something and shared for
  the others.
- Methods:
  - `OPTIONS`: `DAV: 1, 2`.
  - `GET`/`HEAD`: RFC 9110's preconditions and a single byte range. `LocalFs` sends the file
    itself (`FileBody`). A collection's `GET` answers an HTML listing.
  - `PUT`: 201 or 204; 409 without a parent collection; 405 on a collection.
  - `DELETE`: depth infinity only; members first; failures listed in a 207.
  - `MKCOL`: 415 for a body.
  - `COPY` and `MOVE`: `Destination` on this server and under the prefix (else 502),
    `Overwrite` (412), `Depth` 0 or infinity for `COPY`. `MOVE` uses `rename`, and copies then
    deletes when that answers `Unsupported` or `CrossesDevices`.
  - `PROPFIND`: `Depth` 0, 1 or infinity, the last refusable with 403 and
    `DAV:propfind-finite-depth`; `allprop`, `propname` and `prop`.
  - `PROPPATCH`: applies all instructions in order or none. A live property answers 403 and
    the rest of the request 424.
  - `LOCK`/`UNLOCK`: write locks, exclusive or shared, depth 0 or infinity. A `LOCK` with no
    body refreshes a lock. Locking an unmapped URL makes an empty resource (section 7.3).
    Conflicts answer 423 with `DAV:no-conflicting-lock`.
- Live properties: `resourcetype`, `creationdate`, `getlastmodified`, `getcontentlength`,
  `getcontenttype`, `getetag`, `supportedlock` and `lockdiscovery`. Dead properties (any other
  name, `DAV:displayname` included) are kept in memory by path. `COPY` copies them, `MOVE` moves
  them and `DELETE` drops them.
- Locks are kept in memory, with `urn:uuid:` tokens from the system's random generator. The
  default timeout is an hour and the most granted is a day (`Infinite` gets that). An expired
  lock is dropped the next time the table is read, so no timer runs. A change to a locked
  resource must submit the token of a lock that covers it (one is enough among shared locks).
  A deep change (`DELETE`, the source of a `MOVE`, an overwritten destination) must do so for
  every locked resource below it too. A lock on the parent collection counts when a member is
  added or removed.
- `If` header: tagged and untagged lists, `Not`, state tokens and entity tags. A malformed
  header answers 400; a header none of whose lists holds answers 412. The tokens of the lists
  that hold are the ones submitted. A list can hold without submitting a token, as in
  `(Not <DAV:no-lock>)`; the change then answers 423.
- Paths: each segment is percent-decoded and must be UTF-8, without `/`, `\` or NUL. `.` and
  empty segments are dropped, and a `..` that would climb above the root answers 403.
  `LocalFs` checks that the existing part of every path canonicalizes inside its root, so a
  symbolic link that leads out serves nothing, and a dangling link is never written through.
- XML: a small namespace-aware reader and writer of our own. It refuses DOCTYPE, so no entity
  can expand, and it limits nesting to 64 levels. A dead property is stored as its element and
  written back with its namespaces declared on it.

## Consequences

- akio serves WebDAV with no dependency beyond akio-http and akio-crypto (random tokens).
- Request bodies are buffered, so `HttpConfig::max_body_bytes` (1 MiB by default) bounds a
  `PUT`. The example raises it to 256 MiB. Streaming large uploads into the file system is a
  follow-up.
- Locks and dead properties last as long as the `WebDav` value. A restart loses them, and
  `LocalFs` keeps no property sidecars.
- Changes are serialized across the whole tree, which is simple and correct but limits
  concurrent writers.
- Not supported:
  - multiple byte ranges (answered in full);
  - `PROPFIND` `include`, which is accepted but adds nothing, since `allprop` already returns
    every live property;
  - ACL (RFC 3744), versioning (RFC 3253), quota properties (RFC 4331), `SEARCH`;
  - the `Depth: 1` of `LOCK`, which RFC 4918 does not define (400).
- akio-http answers extension methods on servers with HTTP/2 enabled, which other protocols
  built on extension methods needed as well.

## Verification

- Unit tests (`cargo test -p akio-webdav`):
  - XML: namespaces, entities, CDATA, refused documents, the depth limit, and round trips
    (high Unicode included);
  - paths: normalization, traversal, the prefix, hrefs that parse back;
  - both file systems against one script, and `LocalFs` refusing links out of its root;
  - lock conflicts, checks, expiry with no timer, `Timeout`, and `If` parsing;
  - dead properties through copy, move and delete;
  - dates, ranges and entity tags.
- `tests/server.rs` drives a real server over HTTP/1.1 connections:
  - every method;
  - the statuses 400, 403, 404, 405, 409, 412, 415, 416, 423, 502 and 507;
  - exclusive, shared, depth-0 and collection locks with tagged `If` lists;
  - `PROPPATCH`'s all-or-nothing;
  - traversal attempts, encoded and not;
  - a mount prefix;
  - a local directory, including a 200 KB file sent from disk with a range, and a link out of
    the root;
  - `handle` in process.
- akio-http's `tests/h2.rs` checks that `PROPFIND`, `MKCOL`, `LOCK` and an `X-CUSTOM_1` method
  opening a connection get HTTP/1 answers, and that bytes that are no request line still get
  the `GOAWAY`.
- Interop with curl (`MKCOL`, `PUT`, `COPY`, `PROPFIND`, `LOCK`, and a `MOVE` refused 423)
  against `examples/webdav-serve.rs`. litmus was not run: it is not installed on the
  development host.
- Interop, 2026-12-02, against `examples/webdav-serve.rs` over `MemFs` and over `LocalFs`
  with a state file:
  - litmus 0.18 (`basic`, `copymove`, `props`, `locks`, `http`): 106 of 106 pass on both
    trees, no warnings;
  - rclone 1.76 (`copy`, `check`, `sync`, `moveto`, `copyto`, `mkdir`, `purge`, `delete`,
    `about`), with a 50 MB file and names with spaces, `%` and CJK characters;
  - cadaver 0.28 (`mkcol`, `put`, `get`, `lock`, `discover`, `unlock`, `propset`, `propget`,
    `propnames`, `copy`, `move`, `rm`, `rmcol`);
  - macOS `mount_webdav` (Finder's client): directories, writes, appends, renames, copies, a
    50 MB file, an empty file, extended attributes (as `._` files). Its `statfs` shows 0
    bytes: the client never asks for the RFC 4331 quota properties.
  - This found one bug, fixed then: a `PUT` with `Content-Length: 0` (an empty file from
    rclone or Finder) got no answer. akio-http dispatches a request without a body whole even
    when `body_mode` asks for a stream, so the upload's sink never heard `End`; `PUT` now
    streams only when `Context::body_streams` says the body is still to come
    (`tests/server.rs` `put_empty`).
