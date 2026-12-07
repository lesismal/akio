---
id: D171
title: 'ADR-211: Pipelined answers share one buffer and one clock read per read'
status: accepted
owner: lesismal
refs:
    - docs/adr/211-pipelined-answers-per-read.md
    - ADR-081
    - ADR-104
    - ADR-106
    - ADR-207
created_at: "2026-11-30T21:57:04+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:30+08:00"
updated_by: lesismal
---

## Context

In the 2026-11-30 HttpArena run ([report](../../bench/results/httparena-2026-11-30/report.md)), akio's pipelined profile (gcannon, 4096 connections, 16 requests per write, GET /pipeline answered with ok) was 6.69M req/s under work stealing and 6.92M under event loops, against viltrum's 9.37M (−26%). The report asked two questions: do the 16 answers to one read go out in one write, and does a request still allocate?

## Decision

1. **Small answers queued inside a callback share one buffer.** In ConnInner::send_owned, when the connection is corked (inside a loop callback, or by the application) and something is queued already, an owned buffer of at most 1 KiB is copied into the queue's tail and goes back to the pool at once. When the tail has no room and is itself small (at most 1 KiB: the callback's first answer, queued as it was), its bytes move into a new tail of at least 4 KiB (one akio-buf size class) together with the new ones, and its buffer goes back to the pool too. The first buffer of a callback is queued as…

## Consequences

- Event loops get the same change: both are in the connection and HTTP/1.1 paths that every scheduling runs. Any protocol that sends several small owned buffers inside a callback now queues them in one buffer. - A queued answer of at most 1 KiB behind another costs a copy into the tail. Sends that do not queue (the socket takes them at once, outside a callback) are unchanged. - Measured (HttpArena with work stealing, 3 rounds against main at 6c62a356): pipelined 1.054× (1.049–1.058), baseline 0.995× (0.987–1.004; the same path measured 0.998–1.006 in an earlier run, so within noise). The rest…
