---
id: D201
title: 'ADR-242: HTTP/1 requests parsed in place, plain responses encoded from their parts'
status: accepted
owner: lesismal
refs:
    - docs/adr/242-h1-request-in-place.md
    - ADR-223
    - ADR-237
created_at: "2026-12-04T16:22:22+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:32+08:00"
updated_by: lesismal
---

## Context

HttpArena (788dd4de, median of 3 at 4096 connections) had akio behind viltrum and aegon on HTTP/1.1: pipelined viltrum 9.32M, aegon 8.87M, akio on io_uring event loops 8.56M, on epoll event loops 8.11M, with work stealing 7.83M; baseline closer (akio on io_uring 1.28M ahead, epoll event loops 1.12M against viltrum's 1.20M).

## Decision

Build each aggregate where it stays, and move pointers or nothing:

## Consequences

HttpArena on gpu51, the same run, three rounds in alternating order (mean req/s; main is origin/main before this change, the HttpArena entries' build). The response change alone is "plain":
