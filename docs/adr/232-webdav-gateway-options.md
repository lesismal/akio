# ADR-232: akio-webdav for a gateway's handler

English | [简体中文](232-webdav-gateway-options.zh-CN.md)

Status: accepted (2026-12-03). akio-webdav; akit A333 (akit's `webdav` handler, fit's I237-I241).

## Context

akit serves a directory over WebDAV as fit does: a handler behind the route's middleware, with
its disk work on a bounded pool, a share that may be read-only, hidden names, bounds on what a
client can make it hold, locks taken in the name of the user the middleware let in, locks that
outlive a reload and are seen by every route on the directory, an Admin API that lists and
removes locks, counters of uploads, and locks shared by several instances through Redis. fib's
`webdav.Handler` has the fields for this (fib A105-A109); akio-webdav had none of them. Its
requests ran on the engine's logical pool with no wait bound, its locks were a private table, its
state lived and died with one `WebDav` value, and it served access control, versioning and
`SEARCH` always.

## Decision

New builder methods on `WebDav`, each off by default so that a server built as before behaves as
before:

- `pool(Arc<akio_pool::Pool>, wait)`: every request's file system work, a `PUT`'s later writes
  included, runs on that pool. A full queue answers 503 at once; a request not taken up within
  `wait` is answered 503 then, with `Retry-After`, by `Detached::deadline` (akio-http's timer, no
  thread of akio-webdav's). Once taken up, work runs as long as the file system takes.
  `on_refused(f)` is told of each such 503.
- `read_only(true)`: `OPTIONS`, `GET`, `HEAD` and `PROPFIND` only, the rest 405 before anything is
  looked up; `OPTIONS` says `DAV: 1`, with which Finder and Explorer mount read-only.
- `hide(f)`: a path with a hidden segment is 404, a `COPY`/`MOVE` to one 403, and `PROPFIND`,
  `SEARCH` and listings leave hidden members out; a `DELETE`, `COPY` or `MOVE` of their
  collection takes them along.
- `listing(false)`: `GET` of a collection 403.
- `max_xml_bytes(n)`: a body of any method but `PUT` past `n` is 413. Bodies are then streamed
  (`BodyMode::Stream`), bounded by `limit_body` and gathered by the server, since a buffered body
  is read whole before the service sees it.
- `max_propfind_responses(n)`: past `n` resources a multistatus ends with 507 for the request's
  URL, as fib and Apache answer; the walk stops there.
- `extensions(false)`: RFC 4918 classes 1 and 2 alone: other methods 405, `<prefix>/.webdav/` 404,
  `?version=` an ordinary query, `OPTIONS` says `DAV: 1, 2`.
- `principal(f)`: the user, read from the `Context` on the I/O thread (a middleware's
  `set_local`), where no `authenticate` is set. Every lock records its user (`Lock::principal`).
  A token counts as submitted only in its user's requests (RFC 4918 section 6.4): someone else's
  change answers 423, their `UNLOCK` or refresh 403. This also holds with `authenticate`, which
  it did not before: a fix.
- `on_put(f)`: once per `PUT` that got as far as a writer, with its path, the bytes taken and the
  error it ended with (the file system's, `FileTooLarge` past `max_put_bytes`, `UnexpectedEof`
  for a client gone mid-body, found when the upload is dropped).
- `LockSystem`, a public trait (`lock`, `refresh`, `unlock`, `get`, `covering`, `check`,
  `remove_tree`), with `Lock`, `NewLock` (and `NewLock::new`, for a lock system's own tests) and
  `LockError` (`Conflict`, `Locked`, `TooManyLocks`,
  `Unavailable`). `MemLocks` is the in-memory one, with `new(max)`, `set_max`, `len`, `list` and
  `remove(token)`. `lock_system(Arc<dyn LockSystem>)` and `mem_locks(Arc<MemLocks>)` give one;
  `TooManyLocks` and `Unavailable` answer 503 with `Retry-After`, and while the locks are out of
  reach `GET` and `PROPFIND` are served without them. `check_locks` and `new_token` help a lock
  system of one's own check as `MemLocks` does.
- `state()` / `with_state(DavState)`: locks, dead properties, ACLs and owners, versions, the
  persisted state file and the region holds, shared with another `WebDav` on the same file
  system: one built for a new configuration takes over the old one's, and two routes on one
  directory serve it as one.

The state file's `lock` line gains a ninth field, the principal; lines of eight fields are read
as before. Only a `MemLocks` has its locks saved by `persist`.

## Consequences

- akit's handler maps fit's params one to one and needs no wrapper around akio-webdav's work.
- A request on a given pool waits for its worker at most `wait`. A job already queued when its
  request is answered 503 keeps its queue slot until a worker takes it and finds the request
  gone; a hung file system can then fill the queue, and later requests are refused at once,
  which is the bound wanted.
- `max_xml_bytes` streams the bodies of every method, so the server gathers them itself; the
  cost is one copy, as the buffered path made.
- The principal check changes behaviour for servers with `authenticate`: a token sent by another
  user no longer passes. RFC 4918 asks for it.

## Update (2026-12-03)

Every 503 akio-webdav answers says `Retry-After: 1`, as fib's handler does: at first a request
past the pool's wait said the wait in seconds, which told a client to stay away as long as the
disk had kept the request waiting. `NewLock::new` builds the request a lock system is given, for
a lock system's tests outside the crate (akit's Redis locks are checked against `MemLocks`).

## Tests

`tests/gateway.rs`: `read_only`, `hidden_names`, `no_listing`, `bounded_xml_and_propfind`,
`bounded_locks`, `locks_belong_to_their_user`, `rfc4918_alone`,
`a_held_pool_answers_503_past_the_wait` (a held worker, a queued request answered past the wait,
a full queue at once, a `PUT` refused), `the_put_hook` (whole, past the bound, cut mid-body),
`shared_state` (a lock and a dead property seen through a second server), and
`a_lock_system_out_of_reach` (503 with `Retry-After` for changes and `LOCK`, reads served, the
lock in force once back). Unit tests: `MemLocks` bounded, conflicts and checks through the trait,
and the state file's round trip with a principal.
