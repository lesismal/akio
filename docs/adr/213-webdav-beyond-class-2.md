# ADR-213: WebDAV beyond class 2: streamed uploads, region locks, saved state, ACL, versioning, SEARCH

English | [简体中文](213-webdav-beyond-class-2.zh-CN.md)

Status: accepted (2026-12-01). Lifts the limits ADR-212 listed; ADR-214 does what it left out and moves versions to their own URLs.

## Context

ADR-212's server had these limits:
- `PUT` bodies were buffered, so `HttpConfig::max_body_bytes` bounded uploads.
- Locks and dead properties lived only in memory.
- One `RwLock` serialized every change across the tree.
- Multiple byte ranges were answered in full.
- No quota properties, ACL, versioning or `SEARCH`.

## Decision

**Streamed `PUT`.** `WebDav::body_mode` asks for `PUT` bodies as a stream.
- `FileSystem::create_writer(path)` returns a `FileWriter` (`write`, then `commit`). Its default,
  `None`, makes the server gather the body in memory and call `write`.
  - `LocalFs` writes to a temporary file (`.~akio-put-<random>`, left out of listings) in the
    target's directory, and `commit` renames it over the target.
  - `MemFs` keeps the bytes and checks its capacity as they arrive.
- The request is checked first, on the logical pool, while the body may already be arriving.
  Chunks are queued on the I/O thread, and a pool job writes them. Only one job runs at a time,
  and none waits for data: a chunk that arrives while no job is running starts one.
  - Over 4 MiB queued holds the connection's reads (`BodyReads::hold`); under 1 MiB resumes
    them.
- When the body ends, the request is checked again: locks, ACL and the parent, which may have
  changed meanwhile. Then the writer is committed. The file is replaced whole, or not at all;
  a failed or refused upload drops the writer, which removes the temporary file.
- `WebDav::max_put_bytes` bounds a body (413, via `Context::limit_body`). Nothing else does:
  `HttpConfig::max_body_bytes` no longer applies to `PUT`.

**Region locks** replace the tree-wide lock.
- A request takes the regions it reads and changes in one step: a path, alone or with
  everything below it, shared or exclusive. For example, `PUT` takes its file exclusive and its
  parent shared, `DELETE` and `MOVE` take subtrees exclusive, and `PROPFIND` with depth takes
  its subtree shared.
- Two regions conflict when they overlap and either is exclusive. A request waits on a
  condition variable, woken when regions are released, until none of its regions conflicts.
  Since all regions are taken together, two requests cannot each hold what the other waits for.
- A streamed `PUT` holds its regions only while it checks and commits, not while the body
  arrives.

**Saved state.** `WebDav::persist(dir)` keeps dead properties, locks (with their wall-clock
expiry), ACLs, owners and version histories in `dir/state`, a line-oriented text file with
percent-encoded fields.
- It is written whole, to a temporary name and then renamed, after each request that changed
  the state.
- It is read at startup. Entries for resources that no longer exist are dropped, and so are
  expired locks.
- Version contents go under `dir/versions/<history>/<n>`.

**Ranges.** Several byte ranges are sorted, and overlapping or adjacent ones merged.
- One range left answers as a single range.
- Several answer `multipart/byteranges`, read from the file at their offsets.
- More than 16 ranges, or more than 64 MiB in all, answer the whole body.

**Quota (RFC 4331).** `FileSystem::quota(path)` returns a `Quota` (`used`, `available`), with a
default of `None`.
- `LocalFs` reports its file system's space (`akio_sys::fs::space`).
- `MemFs` reports its capacity.
- `DAV:quota-used-bytes` and `DAV:quota-available-bytes` are returned only when named.

**Access control (RFC 3744).**
- `WebDav::authenticate(f)` names the user of a request: `Ok(None)` for anonymous, `Ok(Some)`
  for a user, `Err` for wrong credentials (401). `basic_auth(realm, check)` builds one for HTTP
  Basic, decoded with akio-crypto's base64.
- `Ace { principal, grant, privileges, protected }`:
  - Principals: `All`, `Authenticated`, `Unauthenticated`, `User(name)` (the `DAV:href`
    `<principals>/<name>`, default `/principals/`), and `Owner` (the user who made the resource).
  - Privileges: RFC 3744's eleven, with their aggregates (`all`, `write`, `read-acl`).
- The ACEs that apply to a resource are its own, then each ancestor's, nearest first, then
  `default_acl` when the root has none. The first ACE that matches the user and covers the
  privilege decides; if none does, the privilege is denied. The default ACL grants everything
  to everyone, and while no ACL is set the checks are skipped.
- Required privileges:
  - `read`: GET, HEAD, PROPFIND, SEARCH, REPORT, and the source of a COPY;
  - `write-content`: PUT on an existing file, LOCK, and versioning;
  - `bind` on the parent: creating;
  - `unbind` on the parent: DELETE, and the source of a MOVE;
  - `write-properties`: PROPPATCH;
  - `unlock`: UNLOCK;
  - `write-acl`: ACL.
- A refusal answers 401 with a challenge when the user is anonymous and there is an
  authenticator. Otherwise it answers 403 with `DAV:need-privileges`. In a PROPFIND, a member
  the user may not read gets a 403 response.
- The `ACL` method sets a resource's ACEs. It refuses `invert` (`DAV:no-invert`), inherited
  ACEs, unknown privileges (`DAV:not-supported-privilege`), unknown principals
  (`DAV:recognized-principal`), and changes to protected ACEs
  (`DAV:no-protected-ace-conflict`). `WebDav::set_acl` does the same from code.
- Properties, returned when named: `owner`, `acl` (needs `read-acl`),
  `current-user-privilege-set` (needs `read-current-user-privilege-set`),
  `supported-privilege-set`, `acl-restrictions`, `inherited-acl-set`,
  `principal-collection-set`, and `current-user-principal` (RFC 5397).

**Versioning (RFC 3253's core).**
- `VERSION-CONTROL` starts a linear history of a file, with version 1 holding its content.
  Collections answer 403.
- `CHECKOUT` and `CHECKIN` work as in the RFC. `CHECKIN` makes a new version, answers 201 with
  its `Location`, and takes the file's dead `DAV:comment` with it.
- `UNCHECKOUT` writes the checked-out version back.
- Versions are read-only resources at `<url>?version=N`: GET, HEAD and PROPFIND work, and other
  methods answer 405 with `DAV:cannot-modify-version`.
- A `PUT` to a checked-in file makes a new version (auto-versioning).
  `WebDav::auto_version(false)` refuses it instead, with 409
  `DAV:cannot-modify-version-controlled-content`.
- `REPORT DAV:version-tree` lists the versions with `version-name`, `creator-displayname`,
  `comment`, `predecessor-set`, `successor-set` and `checkout-set`.
- `MOVE` takes the history along and `DELETE` drops it.
- Properties: `checked-in`, `checked-out`, `auto-version` and `supported-report-set`.

**SEARCH (RFC 5323), `DAV:basicsearch`.**
- `select` takes `prop` or `allprop`. `from` takes one or more scopes, relative or absolute,
  with a depth.
- `where` supports `and`, `or`, `not`, `eq`/`lt`/`gt`/`lte`/`gte` (numeric when both sides are
  numbers, dates for the date properties, `caseless` text otherwise), `like` (`%`, `_`, `\`),
  `is-collection`, `is-defined`, and `contains`. `contains` matches content, case-insensitively,
  for files up to 16 MiB. `language-*` is never true.
- `orderby` takes several keys, each ascending or descending. `limit` takes `nresults`.
- Matches the user may not read are left out. A missing scope gets a 404 response.
- A query that is not basicsearch answers 422 (`DAV:search-grammar-supported`), and malformed
  XML answers 400.
- `OPTIONS` says `DASL: <DAV:basicsearch>`, and collections have
  `DAV:supported-query-grammar-set`.

`OPTIONS` advertises `DAV: 1, 2, access-control, version-control`.

## Consequences

- Uploads of any size go straight to disk. A slow upload holds nothing but its own connection
  until its body has arrived.
- Each change rewrites the state file, which costs time in proportion to the state's size;
  this suits thousands of entries, not millions. Without `persist`, nothing is written.
- `SEARCH` takes the whole tree shared while it runs, so changes wait for it.
- Not done:
  - principal resources: principal URLs name users in ACLs but are not served;
  - RFC 3744's `principal-match` and `acl-principal-prop-set` reports;
  - RFC 3253 beyond its core: workspaces, baselines, labels, merge, and versioned collections;
  - `SEARCH` query schema discovery;
  - `LOCK` with `Depth: 1`, which RFC 4918 does not define (400).

## Verification

- Unit tests (`cargo test -p akio-webdav`, 40):
  - region conflicts, and a waiter woken by the release;
  - ACL evaluation, inheritance, aggregates and principal parsing;
  - SEARCH parsing, `like`, comparisons and dates;
  - version stores in memory and on disk;
  - a state file round trip, with stale entries dropped and a damaged file refused;
  - multiple ranges, merged.
- `tests/features.rs` (12) runs over real HTTP/1.1 connections:
  - a 24 MiB `PUT` and a chunked one to disk, with no temporary file left;
  - `max_put_bytes` (413) and a full `MemFs` (507) leaving the old content;
  - a slow upload while GET, PUT, PROPFIND infinity and a sibling PUT complete, with the file
    absent until its body is complete;
  - a lock taken mid-upload refusing the commit (423);
  - multipart ranges from memory and from disk;
  - quota properties;
  - Basic authentication (401 and challenge), the ACL method, 403 with `need-privileges`, 403
    in a PROPFIND listing, ACL properties, owner privileges, and bad ACL requests;
  - SEARCH with ordering, `like`, `contains` and a limit;
  - versioning end to end, with and without auto-versioning;
  - state that outlives a restart: properties, a lock that still refuses, an ACL that still
    denies, an owner, and versions.
- ADR-212's 17 integration tests still pass.
- With curl against `examples/webdav-serve.rs`: a 50 MB upload with `Expect: 100-continue`
  matches byte for byte, two ranges answer `multipart/byteranges`, and a `SEARCH` returns the
  file.
