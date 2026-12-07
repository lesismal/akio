---
id: D192
title: 'ADR-232: akio-webdav for a gateway''s handler'
status: accepted
owner: lesismal
refs:
    - docs/adr/232-webdav-gateway-options.md
created_at: "2026-12-03T02:31:30+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:31+08:00"
updated_by: lesismal
---

## Context

akit serves a directory over WebDAV as fit does: a handler behind the route's middleware, with its disk work on a bounded pool, a share that may be read-only, hidden names, bounds on what a client can make it hold, locks taken in the name of the user the middleware let in, locks that outlive a reload and are seen by every route on the directory, an Admin API that lists and removes locks, counters of uploads, and locks shared by several instances through Redis. fib's webdav.Handler has the fields for this (fib A105-A109); akio-webdav had none of them. Its requests ran on the engine's logical…

## Decision

New builder methods on WebDav, each off by default so that a server built as before behaves as before:

## Consequences

- akit's handler maps fit's params one to one and needs no wrapper around akio-webdav's work. - A request on a given pool waits for its worker at most wait. A job already queued when its request is answered 503 keeps its queue slot until a worker takes it and finds the request gone; a hung file system can then fill the queue, and later requests are refused at once, which is the bound wanted. - max_xml_bytes streams the bodies of every method, so the server gathers them itself; the cost is one copy, as the buffered path made. - The principal check changes behaviour for servers with…
