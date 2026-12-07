---
id: D099
title: 'ADR-103: Timers on the I/O loop'
status: accepted
owner: lesismal
refs:
    - docs/adr/103-loop-timers.md
created_at: "2026-11-23T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:27+08:00"
updated_by: lesismal
---

## Context

Every I/O loop already had a timer wheel (akio-timer), but only for the engine's own deadlines (idle, write, handshake and connect timeouts). An application that wanted to do something on a connection later — answer in 10 ms, retry, enforce a per-request deadline — had no timer of its own: the book said "your own timer thread". So the reply was produced on that thread and crossed back: a lock to queue the work, Detached::respond (or Conn::send) from a foreign thread taking the connection's locks and writing its socket there, and, when the write did not complete, a command posted to the loop…

## Decision

1. **akio_core::timer** (re-exported as akio::timer): after(delay, f) -> Result<Timer> schedules f: FnOnce() + 'static on the **calling** I/O thread's wheel. The wheel lives in a thread-local installed by the loop when it starts and removed when it exits, so scheduling and firing take no lock and involve no other thread; f need not be Send. Off an I/O thread after returns Error::Closed; on_loop() tells which case applies. 2. **Timing**: millisecond ticks from the loop's start; the deadline is the first tick at or after now + delay, so a timer never fires early. Each loop iteration polls with…

## Consequences

- Additive API: akio::timer::{after, on_loop, Timer, MAX_TIMERS_PER_LOOP, MAX_DELAY}, akio_http::Context::after. install, uninstall, fire, next_wait, poll_timeout are #[doc(hidden)] backend plumbing. akio-core now depends on akio-timer (already a workspace crate; no new third-party dependency). - A loop without timers pays a thread-local read per iteration. - Measured on gpu51 (HttpArena async, same-run A/B, 3 rounds; akio = the timer threads, akio-timer = Context::after): akio 571,051 / 572,687 / 572,587 req/s, akio-timer 597,215 / 602,551 / 600,046 (+4.8 %). Not measurably slower where no…
