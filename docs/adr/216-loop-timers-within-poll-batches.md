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
- The io_uring loop (`akio-uring` `reactor.rs`) at first. It took the same change the same day; see
  the addendum.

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

## Addendum: the io_uring loop (2026-12-01)

The io_uring event loop had the same structure: loop timers fired once after the batch of
completions, and sends were submitted at the top of the next iteration. It now does what the epoll
loop does: after every `TIMER_CHECK_EVENTS` = 64 completions of a batch, it calls
`akio_core::timer::fire()`. When that ran any timer, it drains the loop's commands, queues the sends
they made (`submit_sends`) and submits the ring (`submit`, which does not wait). Without that last
step, what a timer sent would still wait for the end of the batch.

Same-run A/B on gpu51, set up as above (3 rounds, best of 3 runs, one `quiet.sh` window), event
loops only. `main` is `1bcbcc42` (ADR-216 on epoll). Entries built from it: `ep` (epoll), `u0`
(io_uring, `AKIO_BACKEND=uring`) and `cap` (epoll with the poll batch cut from 1,024 to 256 events).
`u1` is io_uring with this change. Full numbers are in BENCHMARKS, "Loop timers within poll
batches".

- `async`, io_uring: 780k → 798k req/s, **1.023×** (rounds 1.012–1.023). Every other profile within
  ±1%, apart from `json-comp` at 1.012× and 1.013×.
- **The poll batch cap does nothing more**: `cap` against `ep` is 1.003× on `async` (rounds
  1.002–1.005) and within ±1% elsewhere, apart from `json-comp` at 16,384 connections (1.018×).
  Firing timers within the batch already bounds their lateness, so the cap stays at 1,024.
- **Segments per request on `async`**: measured afterwards from `nstat` over 5 s of load (`ep` and `u1`,
  outgoing segments over the requests the load generator reported). epoll sends **3.09** per request
  with this change, about what ADR-208 measured before it (3.06); io_uring sends **2.77**, about what
  work stealing sends (2.81). So firing timers within the batch did not change the segments: the
  extra ones go with the backend, not with the timer path. The figures are approximate: `perf stat`
  ran in the same window, and io_uring's load ran about 10% below its A/B rate (epoll's was within
  1%).
- **What remains of the `async` gap is the backend.** On every profile of this run, io_uring event
  loops beat epoll event loops: `async` 1.229× (798k against 649k, 0.90 of viltrum's 882k against
  0.74), `baseline` 1.133×, `echo-ws` 1.06–1.12×, `pipelined` 1.066×, `json-comp` 1.05–1.06×.
  Nothing in the timer path is left to take cheaply. Whether event loops should default to
  io_uring is a separate decision with its own tests and risks, and it is not made here.

## Alternatives

- **A smaller poll batch.** It would bound timer lateness too, but it costs one `epoll_wait` per
  batch on every workload, not only on loops that have timers.
- **Check the clock every event.** That adds a clock read per event, for lateness bounded at a few
  microseconds instead of tens. The difference does not matter for millisecond timers.
- **Fire timers from a separate timer thread.** That would add cross-thread sends and locks to a
  loop that is single-threaded by design (ADR-103).
