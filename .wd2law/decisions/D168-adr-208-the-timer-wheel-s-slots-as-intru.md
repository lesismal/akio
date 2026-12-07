---
id: D168
title: 'ADR-208: The timer wheel''s slots as intrusive lists, and what per-request timers cost'
status: accepted
owner: lesismal
refs:
    - docs/adr/208-timer-wheel-lists.md
    - ADR-103
created_at: "2026-11-30T15:24:24+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:30+08:00"
updated_by: lesismal
---

## Context

HttpArena's async profile sends GET /delay/10 over 32,000 held connections; the entry answers each one from a loop timer (Context::after, ADR-103). On 2026-11-30 work stealing reached about 707k req/s, event loops 603k and viltrum 881k. The report asked what tens of thousands of concurrent timers cost in the timer structures (arm, cancel, fire, wake), how the firing spreads over the workers under work stealing, and whether a hierarchical wheel, batch firing and no allocation per timer would make timers cheaper.

## Decision

1. **The wheel's slots are intrusive doubly linked lists through the slab** (prev, next and the list's location in each entry; a head and a tail per slot). Scheduling allocates nothing once the slab has grown to the number of timers pending; a cancel unlinks the entry and frees it at once, so the slab holds what is pending, not what was ever scheduled. Timers due on the same tick fire in the order they were scheduled (unless one of them came down from a higher level meanwhile; ties were in no particular order before). 2. **A bitmap per level** says which slots hold timers: next_deadline is…

## Consequences

- akio-timer's Wheel API is unchanged. Every user of it gains the same thing: the epoll, kqueue, io_uring, UDP and work-stealing pollers' engine timers (idle, write, connect and handshake timeouts) and the loop timers. Memory per pending timer grows by 10 bytes (the links and the location), and stays bounded by what is pending. - Microbenchmark (gpu51, cargo run --release -p akio-timer --example wheel-bench, pinned to one CPU, median of 5 passes, two rounds; ns per operation, old wheel / new wheel): arm 10 ticks out and fire, 4,000 pending: 4.1 / 4.7 (the links are written on schedule and on…
