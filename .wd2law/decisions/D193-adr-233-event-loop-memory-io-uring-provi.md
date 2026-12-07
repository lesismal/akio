---
id: D193
title: 'ADR-233: Event-loop memory: io_uring provided buffers filled in pieces and kept in circulation by load, a smaller LoopConn'
status: accepted
owner: lesismal
refs:
    - docs/adr/233-event-loop-memory.md
    - ADR-229
created_at: "2026-12-03T08:19:05+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:32+08:00"
updated_by: lesismal
---

## Context

ADR-229 split akio's anonymous memory in HttpArena async (32000 connections, 8 loops) and left two event-loop items open:

## Decision

1. **Provided buffers consumed in pieces** (akio-uring BufGroup, Linux 6.12 on). The group registers its ring with IOU_PBUF_RING_INC. The kernel then fills a buffer one read after the other: each completion takes the bytes after the last one's, and says BUF_MORE while the kernel keeps the buffer. The loop tracks how much of each buffer the kernel filled (piece), reads each completion's bytes there, and hands the buffer back only on the completion without BUF_MORE (took). So a thousand 85-byte requests share about 25 pages instead of taking a page each. Where the kernel refuses the flag…

## Consequences

Same-run A/B on gpu51 under quiet.sh: HttpArena's event-loop entry built from main (07e21ec2) and from this change, on io_uring and on epoll, 3 rounds in turned order. Throughput is the best of each run's three passes. Peaks come from the server cgroup's memory.stat.
