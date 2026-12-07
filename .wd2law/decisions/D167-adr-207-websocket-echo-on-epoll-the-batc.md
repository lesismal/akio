---
id: D167
title: 'ADR-207: WebSocket echo on epoll: the batch written at the end of the read, send for one chunk'
status: accepted
owner: lesismal
refs:
    - docs/adr/207-ws-echo-epoll-writes.md
    - ADR-104
    - ADR-106
    - ADR-114
created_at: "2026-11-30T17:30:03+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:30+08:00"
updated_by: lesismal
---

## Context

On the 2026-11-30 HttpArena run (gpu51, 8 server CPUs), akio with work stealing (the default since ADR-104) was 17–20% behind aegon on echo-ws, and 0.880× akio with event loops at 512 connections. ADR-114 had named the per-message costs (UTF-8 checking, unmasking, one send per read), and the plan was to send through the io_uring ring.

## Decision

1. **send for one chunk.** ConnInner::write_queue writes a queue of one byte chunk with send instead of writev. On a socket writev goes through the file write path (the iovec import, the write checks, the modify notification) before it reaches the socket; send goes to the socket directly. An echo's or a batch's answer is one chunk. Two or more chunks keep writev. 2. **The batch is written at the end of the read.** A plain WebSocket session (ADR-114) collects what its handler sends during one read, then gave it to the connection's queue, under the loop's cork, and the loop wrote the queue…

## Consequences

HttpArena on gpu51, same-run A/B, 3 rounds (akio-steal = main vs akio-steal-we = this branch, both work stealing on epoll): see docs/BENCHMARKS.md, "WebSocket echo on epoll (ADR-207)".
