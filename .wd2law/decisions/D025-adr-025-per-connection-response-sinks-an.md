---
id: D025
title: 'ADR-025: Per-connection response sinks and reused request targets'
status: accepted
owner: lesismal
refs:
    - docs/adr/025-per-connection-response-sink.md
    - ADR-081
created_at: "2026-11-18T05:04:24+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

After the HTTP/3 allocation pass (CHANGELOG "fewer allocations per HTTP/3 request") two allocations per request were left that looked like they needed a public API change:

## Decision

1. **A sink per connection, a tag per request.** akio_http::transport gains trait ConnSink: Send + Sync + 'static { fn send(&self, tag: u64, resp: Response); fn start_stream(&self, tag: u64, resp: Response) -> Option<Box<dyn BodySink>>; }, the handle SharedSink (SharedSink::new(sink), Clone, get()), and dispatch_conn(service, req, &SharedSink, tag: u64) / start_conn(service, req, &SharedSink, tag) -> Started. The transport keeps one sink per connection and tells requests apart by a tag of its choosing. A request's way back is then one uncontended reference count increment on a per-connection…

## Consequences

- Allocator calls per request (malloc, calloc, realloc and posix_memalign, counted with bpftrace uprobes on gpu51, x86_64): quic-bench h3 both ends 11.0 → 9.0; HTTP/1.1 server 6.0 → 5.0, pipelined 6.0 → 5.0, h2c 6.5 → 5.5. - Same-run A/B on gpu51 under quiet.sh: - HTTP/3 1.0059× (two runs of 7 alternating rounds: 1.0087× and 1.0032×). - Server user-space cycles per request (perf stat, medians of 7): HTTP/1.1 0.951×, pipelined 0.968×, h2c 0.973×. - User-space instructions per request −1.2% to −1.4% in all three. - These requests still allocate their own target: those whose handler detaches or…
