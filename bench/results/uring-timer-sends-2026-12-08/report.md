# M15-T52: answers sent from loop timers on io_uring loops, as ring sends

2026-12-08, the benchmark host (Ryzen 7 7800X3D, 16 threads, Linux 7.0.0-44), akio `a9385326`
(main). The run took `/root/bench.lock` exclusively. The host was not quiet: a Docker PGO build was
waiting for the lock, and the load average stayed at 6.6-9.2 for the whole run
([raw/env.txt](raw/env.txt)). Only same-run ratios are reported. Server: `http-bench … 4 uring`
(4 io_uring event loops, ring sends of ADR-106) with a `/delay/:ms` route that answers from a
loop timer (`Context::after`, as in HttpArena's `async`). It is pinned to CPUs 0-3, with load on
CPUs 4-11 (`h2load --h1 -t 8`). Scripts: [tools/build.sh](tools/build.sh),
[tools/ab.sh](tools/ab.sh).

## What was looked for

M15-T01 ([uring-loop-2026-12-08](../uring-loop-2026-12-08/report.md)) profiled the io_uring loop
on echo, keep-alive and pipelined HTTP/1. In those workloads every answer is sent inside the
connection's callback. The loop corks that callback's output and submits it as a ring send. It
found nothing left to gain there.

HttpArena's `async` takes a different path. Each answer is sent from a loop timer, outside any
callback. The connection is not corked then, so `ConnInner::send` / `send_owned` write the answer
at once with a `sendto` of its own, on io_uring loops as on epoll. This run measured
`async` on `main`: 0 `write`, **1,042,745 `sendto`** and 52,091 `io_uring_enter` in 3 s. That is
one system call per answer, about 20 answers per enter ([raw/sys-b.txt](raw/sys-b.txt)).

## Candidate: leave such sends to the ring ([raw/candidate.diff](raw/candidate.diff))

The candidate adds `LoopLink::batches_own_sends`, which defaults to `false`. On an io_uring
loop's own thread it returns `true`. There, an uncorked send on a ring-send connection is queued
and the loop woken (a self-post), instead of written at once. The loop's next drain describes
the queued bytes as a ring send, which goes out with the batch's other submissions. With the
candidate, `async` made no `sendto` at all and 54,175 `io_uring_enter` in 3 s
([raw/sys-n.txt](raw/sys-n.txt)). It came with a unit test in `akio-core/tests/ring_send.rs`.

Same-run A/B: `b` is `main`, `n` is the candidate. 6 rounds of 10 s, alternating which build
runs first each round, a fresh server for every run ([raw/ab.tsv](raw/ab.tsv)):

| | b req/s (median) | n req/s (median) | n / b per round | n / b (median) | server CPU per request, n / b (median) |
|---|---:|---:|---|---:|---:|
| async, 16,384 connections | 364,779 | 347,109 | 0.971 0.958 — 0.981 0.901 0.870 | **0.958** | 1.046 |
| plaintext, 4,096 connections (control) | 613,312 | 611,777 | 0.997 1.002 1.001 0.996 0.992 0.999 | 0.998 | 1.002 |

Round 3 of `n` on `async` started no request at all: no connection opened
([raw/async-n-3.h2load](raw/async-n-3.h2load)). The server had not come up, so that round is
left out. The other five `async` rounds all favour `main`.

**Not adopted.** The `sendto` per answer is gone, but every answer now costs more in user space:
a command posted to the loop's own queue (lock and push), a drain, `on_wake`, a ring
send's bookkeeping, and a copy into the send queue that is held until the send completes. It
also goes out later, after the rest of the batch. A `sendto` on loopback does the same TCP work in
the kernel that the ring's inline send does, so dropping it saves only the system call's entry
and exit. That saving is smaller than the bookkeeping added. Server CPU per request rose 4.6%
and throughput fell 4.2%. The control (answers sent inside callbacks, the unchanged path) moved
by 0.2%. The candidate is reverted.

## Left

The io_uring loop has nothing left that gains on the measured workloads:

- On echo and keep-alive HTTP/1 (M15-T01), the loop's work is at its floor.
- On `async`, the direct `sendto` from timers is cheaper than routing the answer through the
  ring.
- The in-batch timer check (ADR-216 addendum) is A/B-tested by M15-T51.

What still separates io_uring event loops from viltrum on `async` (0.90) is outside the loop.
It is the kernel's per-request TCP work and the timer-driven send itself, not the loop's
bookkeeping.
