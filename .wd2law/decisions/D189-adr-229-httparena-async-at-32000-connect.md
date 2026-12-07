---
id: D189
title: 'ADR-229: HttpArena async at 32000 connections: a boxed Finish only when it holds something, one Date reading per batch of timers'
status: accepted
owner: lesismal
refs:
    - docs/adr/229-async-32k.md
    - ADR-215
    - ADR-217
    - ADR-223
created_at: "2026-12-03T01:57:39+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:31+08:00"
updated_by: lesismal
---

## Context

In the 2026-12-02 HttpArena rerun (bench/results/httparena-2026-12-02/report.md, section 3), akio's event-loop entry reached 0.927 of viltrum's 877k requests/s in async: 32000 connections, each request answered 10 ms later (GET /delay/10). It ran at 772% CPU on io_uring, and its cgroup peaked at 327 MiB against viltrum's 224 MiB. The entry answers with ctx.after(10ms, |d| d.respond(..)): a loop timer, a detached context, and the response encoded into the send queue (ADR-223).

## Decision

1. **Finish boxed, only when it holds something** (akio-http context). Detached.fin is now Option<Box<Finish>>. detach() boxes the finish only when one of its fields is set. It may be set by filters, extra fields, a started response, a time header, a span, async tasks, or an observer. respond and stream_response take it back, or start from Finish::new() when it is absent. A plain detached request is about 200 bytes smaller while it waits, and the bytes moved at detach and respond shrink by the same amount. A request with filters or a span pays one allocation, as rare as those features are. 2.…

## Consequences

Same-run A/B on gpu51 under quiet.sh, HttpArena async 32000c, main (e2d122ea) against the change. Both are built as the HttpArena entry, on io_uring and on epoll. Three rounds, in turned order. Best of each run's three passes; peaks from the server cgroup's memory.stat:
