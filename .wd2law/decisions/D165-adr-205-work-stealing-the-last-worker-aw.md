---
id: D165
title: 'ADR-205: Work stealing: the last worker awake waits in the driver at once'
status: accepted
owner: lesismal
refs:
    - docs/adr/205-work-stealing-lone-worker-waits.md
    - ADR-104
created_at: "2026-11-30T14:04:44+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:30+08:00"
updated_by: lesismal
---

## Context

The 2026-11-30 HttpArena run measured work stealing (ADR-104, the default) against event loops on the same entry. Two of its findings concern how fast a worker reacts to readiness and what it costs at light load:

## Decision

A worker that runs out of work first checks whether every other worker of its pool is idle: parked (sleeping) or blocked in a driver's epoll_wait (in_poll). If so, it skips the non-blocking poll and the spin and goes straight to the blocking poll (after one look at the queues, which the blocking poll repeats under its own announcement). If the driver is taken (the only other non-parked worker is blocked in it), the worker goes on as before: non-blocking poll, spin, park.

## Consequences

- latency-10k: 11.6 µs of server CPU per request becomes 10.0 µs (event loops 9.54 µs in the arena run). p99 unchanged. - latency-1m, baseline, async: unchanged within noise. - Load balance unchanged (skewed-load check below). - latency-1m's mean against event loops is not fixed: it needs less CPU per request, which is items 3 and 4 of the report (the H/1.1 small-request and pipelining paths), not scheduling.
