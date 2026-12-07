---
id: D090
title: 'ADR-094: Protocol handlers on the logical pool, per protocol, off by default'
status: accepted
owner: lesismal
refs:
    - docs/adr/094-handlers-on-the-logical-pool.md
    - ADR-001
    - ADR-176
created_at: "2026-11-23T22:27:09+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:26+08:00"
updated_by: lesismal
---

## Context

Protocol handlers run on the connection's I/O thread (ADR-001, rules §1). A handler that blocks stalls every connection of that thread, so blocking work had to be moved by hand: detach and answer from a thread of the application's choosing, or Conn::spawn_blocking for raw handlers.

## Decision

- **akio-core.** ConnInner::execute(job) -> Result<(), Job> queues a job on the engine's pool and hands it back, unrun, when the pool refuses it. Conn::execute(work) is the same for applications. It differs from spawn_blocking in having no completion. akio_quic::Connection::execute does the same for QUIC connections. - **akio-http.** - HttpConfig::handlers_on_logical_pool (HTTP/1.1) and H2Config::handlers_on_logical_pool (HTTP/2), both false by default. - When on, a complete request runs its middleware and handler on the pool. Then comes the 500 for a handler that neither answered nor…

## Consequences

- Handlers may block when the switch is on, and multiplexed connections gain per-connection concurrency. The cost is one hand-off per request (a pool queue push and a thread wake-up). The default stays inline, where non-blocking handlers are fastest. - arpc notifies, and requests on HTTP/2, HTTP/3 and arpc, may complete in any order when pooled. HTTP/1.1 responses and each gRPC call's messages keep their order. - Request spans of pooled requests are entered on the pool thread. - Thread-local spare buffers are not recycled for pooled requests.
