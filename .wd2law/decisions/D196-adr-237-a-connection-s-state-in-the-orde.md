---
id: D196
title: 'ADR-237: A connection''s state in the order it is used'
status: accepted
owner: lesismal
refs:
    - docs/adr/237-conn-state-layout.md
    - ADR-229
created_at: "2026-12-04T04:46:55+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:32+08:00"
updated_by: lesismal
---

## Context

ADR-229 left akio's event-loop entry on epoll at about 650k requests/s in HttpArena async (32000 connections, each answered 10 ms after its request), against viltrum's 870k. Its addendum put the cause in throughput itself: with one request in flight per connection, latency is connections over rate, and below about 800k it passes Linux's 40 ms delayed ACK, which adds segments. A gain in throughput has to come first.

## Decision

Both structs are #[repr(C)], in the order of use; their sizes are unchanged.

## Consequences

Same-run A/B on gpu51 under quiet.sh: main (78d9e2fc) against this change, both backends, HttpArena async, baseline and pipelined, 3 rounds with the order rotated; perf stat for 5 s on the server's CPUs during each pass; memory peaks from the cgroup sampler.
