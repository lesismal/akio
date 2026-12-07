---
id: D177
title: 'ADR-217: WebSocket echo under event loops; large queues bypass ring sends'
status: accepted
owner: lesismal
refs:
    - docs/adr/217-event-loop-ws-echo-ring-direct.md
    - ADR-106
    - ADR-207
    - ADR-220
    - ADR-224
created_at: "2026-12-01T14:03:47+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:31+08:00"
updated_by: lesismal
---

## Context

In the 2026-12-01 HttpArena run ([report](../../bench/results/httparena-2026-12-01/report.md), §4), akio's event-loop entry (AKIO_DEFAULT_SCHEDULING=event-loops, epoll) echoed WebSocket messages at 1.31M/s with 512 connections, against aegon's 1.50M (0.87). echo-ws-pipeline was at 0.88. ADR-207 had already cut the shared write path to one send per flush.

## Decision

1. **A flush that finds at least 64 KiB queued writes it from the loop at once, even with ring sends** (RING_DIRECT in akio_core::conn). Below that, the flush describes a ring send as before. The rest of the ring send logic is unchanged: one send in flight per connection, a partial direct write leaves the remainder queued, EAGAIN arms the POLLOUT poll, and the next flush decides again by what is queued. 64 KiB is between what a batch of small answers queues (an echo-ws-pipeline read: well under 1 KiB) and what a large one does (static-h2: hundreds of KB); one syscall per 64 KiB or more costs…

## Consequences

- Same-run HttpArena A/B, 3 rounds in rotating order (main at 478f3d34). Against main on io_uring, the change gives static-h2 1.22× (256 connections) and 1.27× (1024), and is within ±1% on the other 18 profile and connection-count cases measured. Against main on epoll (the entry before this ADR), the event-loop entry gives: - echo-ws 1.12× (512c, 1.31M → 1.46M, 0.97 of aegon's 1.50M), 1.11× (4096c), 1.06× (16384c). - echo-ws-pipeline 1.12× (512c), 1.10× (4096c), 1.06× (16384c). - baseline 1.13×, pipelined 1.06×, async 1.35×, json-comp 1.04×. - static-h2 0.98–0.99×, json-tls and static-tls…
