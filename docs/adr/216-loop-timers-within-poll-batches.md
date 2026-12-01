# ADR-216: Event loops fire due timers within a large poll batch

English | [简体中文](216-loop-timers-within-poll-batches.zh-CN.md)

Status: accepted (2026-12-01). Follow-up of ADR-208 and of the 2026-12-01 HttpArena run (EventLoops
batch, item 1).

## Context

HttpArena's `async` profile has 32,000 connections. Each request schedules a 10 ms timer with
`Context::after`, and the response goes out when the timer fires. On 2026-12-01, event loops
reached 0.684 of the best entry here (viltrum, 882k req/s). Work stealing reached 0.790. No other
scored profile left akio further behind.

ADR-208 measured the cause. Under that load an epoll loop gets 1,000 to 2,000 ready connections
per `epoll_wait`, and it fired loop timers (`akio_core::timer::fire`) once per batch, after the
last event. A batch took about 14 ms, so a timer due early in a batch waited up to a whole batch
longer than 10 ms. That longer cycle lowers the request rate the connections can drive. It also
costs TCP: the client's request is acknowledged on its own before the late response goes out.
That made 3.06 segments per request against 2.81 under work stealing, whose workers fire due
timers before every job (`work_stealing/workers.rs`).

## Decision

In the epoll event loop (`akio-epoll` `reactor.rs`), after every `TIMER_CHECK_EVENTS` = 64 events
of a poll batch, the loop calls `akio_core::timer::fire()`. When that ran any timer, it also
drains the loop's commands (`drain_cmds`) at once: what the timers sent goes out within the
batch, not after it. The check is skipped after the last event of a batch, because the loop
already fires timers there, as before.

- **Event-driven only.** Nothing waits on a clock and nothing retries. The check rides on events
  the loop is handling anyway.
- **Cost.** When no loop timers exist, `fire` returns after a thread-local check. When timers are
  pending but none is due, the cost is one clock read and a wheel advance. So it is one clock read
  per 64 events, a few nanoseconds against microseconds of work per event.
- **Why 64.** An event costs a few microseconds under load, so 64 events take well under a
  millisecond. Firing within a batch bounds how late a timer runs by about 64 events instead of
  by the whole batch.
- **Order.** Timers still run on the loop's thread between two events, never in the middle of a
  callback, as they did at the end of a batch.

Unchanged:
- The batch size of 1,024 events.
- The loop's own deadlines (`fire_timers`: write, connect and handshake timeouts). They are not on
  a request's path and still run once per batch.
- Work stealing, which already fires timers between jobs.
- The io_uring loop (`akio-uring` `reactor.rs`). It has the same structure: timers fire after the
  completion loop, and sends are submitted at the top of the next iteration. It can take the same
  change if io_uring becomes the default for event loops. That question is being measured
  separately.

## Results

HttpArena on gpu51, same-run A/B: each round runs `main` and the change under both schedulings,
best of 3 runs per profile, 3 rounds in rotated order, all under one `quiet.sh` window. Full
numbers are in BENCHMARKS, "Loop timers within poll batches".

- `async` (32,000 connections), event loops: 598k → 646k req/s, **1.079×**. The three rounds gave
  +7.9%, +8.1% and +7.9%.
- `async`, work stealing: 0.998×. That code path did not change.
- Every other profile measured (`baseline`, `limited-conn`, `pipelined`, `echo-ws` at 512, 4,096
  and 16,384 connections, `latency-10k`, `latency-1m`) stayed within ±1% under event loops (medians of the three rounds).
- `json-comp` went 0.980× under event loops, steady over the three rounds. Work stealing, whose
  path this change does not touch, went 0.974× (4,096 connections) and 0.982× (16,384) in the same
  rounds. So the drop is common to the two rebuilt images, not caused by the timer check.

## Alternatives

- **A smaller poll batch.** It would bound timer lateness too, but it costs one `epoll_wait` per
  batch on every workload, not only on loops that have timers.
- **Check the clock every event.** That adds a clock read per event, for lateness bounded at a few
  microseconds instead of tens. The difference does not matter for millisecond timers.
- **Fire timers from a separate timer thread.** That would add cross-thread sends and locks to a
  loop that is single-threaded by design (ADR-103).
