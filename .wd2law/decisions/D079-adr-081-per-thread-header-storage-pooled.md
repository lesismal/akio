---
id: D079
title: 'ADR-081: Per-thread header storage, pooled response heads, HTTP/2 requests without a boxed context'
status: accepted
owner: lesismal
refs:
    - docs/adr/081-per-thread-head-storage.md
    - ADR-025
    - ADR-190
created_at: "2026-11-22T13:10:30+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:26+08:00"
updated_by: lesismal
---

## Context

ADR-025 left these allocations per request: HTTP/2's Box<Context>, the headers buffer and the response allocations. After it, the HTTP/1.1 server made 5.0 allocator calls per request, pipelined HTTP/1.1 5.0, h2c 5.5, and quic-bench h3 (both ends in one process) 9.0. Counting method: bpftrace uprobes on malloc, calloc, realloc, posix_memalign and aligned_alloc in the server process, http-bench on gpu51, h2load. To find where each one comes from, a build with frame pointers and line tables, ustack() per call, and addr2line -i on the frames.

## Decision

1. **Per-thread spare header storage.** Each thread keeps one spare Headers storage for request heads and one for response heads. A spare is a buffer for names and values plus the field-position vector, emptied. Request heads take the request spare: HTTP/1.1 parse_head, HTTP/2 build_request, and akio-h3 through transport::request_headers(fields, bytes). It goes back with the target buffer (ADR-025) when the handler is done with a request it still owns (Context::recycle_request, which replaces recycle_target). Response::with_body takes the response spare, and so do text and everything built on…

## Consequences

- Allocator calls per request, server only (bpftrace, gpu51, epoll and io_uring alike): - HTTP/1.1: 5.0 → 1.0. - Pipelined HTTP/1.1: 5.0 → 1.0. - h2c: 5.5 → 1.0. - quic-bench h3 both ends: 9.0 → 6.0. The server makes 1; the client 4 (response headers 2, body 1, the benchmark's request 1); QUIC about 1. The 1 left on the server is the handler's response body. - Same-run A/B on gpu51 under quiet.sh (7 alternating rounds, medians; server on CPUs 0–3, h2load on 4–11; perf stat on the server over the h2load run):
