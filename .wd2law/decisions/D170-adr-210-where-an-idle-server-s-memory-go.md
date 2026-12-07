---
id: D170
title: 'ADR-210: Where an idle server''s memory goes, and a worker''s read buffer allocated on first read'
status: accepted
owner: lesismal
refs:
    - docs/adr/210-resident-memory.md
    - ADR-108
    - ADR-130
    - ADR-190
created_at: "2026-11-30T21:05:42+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:30+08:00"
updated_by: lesismal
---

## Context

In the 2026-11-30 HttpArena run, akio's entry (work stealing) peaked at 91 MiB at latency-10k (1024 connections, 10k requests/s, almost idle) and at 139 MiB at baseline with 4096 connections. viltrum peaked at 11 and 40 MiB, and fib at 38 MiB. The entry has five listeners: HTTP/1.1 and h2c, TLS HTTP/1.1, TLS HTTP/2, and QUIC. Each listener had .threads(8), so on 8 CPUs it ran 42 threads, and it used mimalloc. The report asked how much of this belongs to akio-buf's pools, the per-listener and per-worker preallocations, QUIC state, thread stacks, and the allocator.

## Decision

1. **A work-stealing worker allocates its read buffer at its first read**, not when it starts. RConn::read already resized the buffer to the live read_buffer (ADR-108), so starting with an empty buffer changes only when it is allocated. Event loops keep allocating at start. The EventLoops batch can make the same change in reactor.rs, where the read path does not yet check the size on every read. 2. **No allocator policy in akio.** akio does not choose the global allocator, so it neither turns THP off nor calls mi_collect on idle. The performance guide gets a section on resident memory (book,…

## Consequences

Three rounds of HttpArena's benchmark.sh on gpu51, the six variants rotated within each round, each round alone under quiet.sh run. Peak memory is HttpArena's docker stats sampling; each cell is the median of the three rounds' best runs:
