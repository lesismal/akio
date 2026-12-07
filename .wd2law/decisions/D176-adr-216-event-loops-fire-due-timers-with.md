---
id: D176
title: 'ADR-216: Event loops fire due timers within a large poll batch'
status: accepted
owner: lesismal
refs:
    - docs/adr/216-loop-timers-within-poll-batches.md
    - ADR-103
    - ADR-208
created_at: "2026-12-01T09:32:10+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:31+08:00"
updated_by: lesismal
---

## Context

HttpArena's async profile has 32,000 connections. Each request schedules a 10 ms timer with Context::after, and the response goes out when the timer fires. On 2026-12-01, event loops reached 0.684 of the best entry here (viltrum, 882k req/s). Work stealing reached 0.790. No other scored profile left akio further behind.

## Decision

In the epoll event loop (akio-epoll reactor.rs), after every TIMER_CHECK_EVENTS = 64 events of a poll batch, the loop calls akio_core::timer::fire(). When that ran any timer, it also drains the loop's commands (drain_cmds) at once: what the timers sent goes out within the batch, not after it. The check is skipped after the last event of a batch, because the loop already fires timers there, as before.
