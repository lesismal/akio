---
id: D136
title: 'ADR-176: HTTP/2 handlers inline by default again'
status: accepted
owner: lesismal
refs:
    - docs/adr/176-http2-handlers-inline-by-default.md
    - ADR-094
created_at: "2026-11-26T08:01:43+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:29+08:00"
updated_by: lesismal
---

## Context

ADR-094 (2026-11-23) added a handlers_on_logical_pool switch to every protocol, off by default. Its update of 2026-11-25 (d33d4dd3) turned H2Config::handlers_on_logical_pool on by default, so that the streams of one HTTP/2 connection are served at the same time rather than one after another on its I/O thread.

## Decision

H2Config::handlers_on_logical_pool defaults to false again, as HttpConfig::handlers_on_logical_pool, H3Config::handlers_on_logical_pool, GrpcServer::handlers_on_logical_pool and Routes::handlers_on_logical_pool do. Nothing else changes: the switch, what it moves and what stays inline, 503 from a full pool, Context::detach_to_pool and Context::suspend_to_pool for single requests. http-bench takes AKIO_BENCH_H2_POOL=1 to serve HTTP/2 on the pool.

## Consequences

- A service whose HTTP/2 handlers block sets handlers_on_logical_pool: true (or sends those requests to the pool one by one). One that does not, and blocks, holds up its connection's other streams and its thread's other connections, as on HTTP/1.1; a handler that waits inline for a client request served by its own I/O thread never gets the answer (rules §1). Both were so until 2026-11-25. - The streams of one connection are served one after another on its I/O thread, in the order their requests complete, which costs nothing while handlers do not block. - Context::after from an HTTP/2 handler…
