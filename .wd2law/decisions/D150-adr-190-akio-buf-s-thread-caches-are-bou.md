---
id: D150
title: 'ADR-190: akio-buf''s thread caches are bounded in bytes, so that work stealing does not multiply them'
status: accepted
owner: lesismal
refs:
    - docs/adr/190-buffer-pool-bytes-per-thread.md
    - ADR-081
    - ADR-104
    - ADR-106
    - ADR-184
created_at: "2026-11-28T13:33:07+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:29+08:00"
updated_by: lesismal
---

## Context

With work stealing the default scheduling on epoll/kqueue (ADR-104), akit-proxy's streamed download lost its memory bound: stream_download (64 MiB to a paced HTTP/1.1 client, the process's resident memory sampled, bound 16 MiB) rose 51-59 MiB in its case framed by a length on gpu51 (16 cores), and passed on event loops and on io_uring. akit suspected its linked backpressure: the upstream connection's hold_reads, set from the client's side, and the client's queued_bytes / on_drain, not taking effect across workers.

## Decision

1. **A thread keeps at most 256 KiB of a size class** (MAX_CACHED_CLASS_BYTES), and still at most 64 buffers: 64 of 512 bytes and of 4 KiB (unchanged), 16 of 16 KiB, 4 of 64 KiB, one of 256 KiB. About 1 MiB per thread in all, against about 21 MiB before. What the caches hold together is still per thread, but now small enough that a pool of workers which all free every connection's buffers stays far below what a relay moves. 2. **No change to the schedulers, hold_reads, queued_bytes or on_drain**: they already took effect across workers. The test keeps both bounds: the bytes waiting for the…

## Consequences

- akit's stream_download passes under work stealing (10 of 10 runs alone on gpu51), so akit can drop akit_runtime::scheduled and its decision 91 once its akio pin moves past this change. - The small classes keep their 64 buffers: an HTTP/1 server's pipelined answers (ADR-106) and response heads (ADR-081) are pooled as before. A thread that frees more than four 64 KiB (or one 256 KiB) buffers before taking them again allocates the rest from the allocator. Not benchmarked; the large classes are used by large queued sends, where the copy costs more than the allocation. - Alternatives not taken:…
