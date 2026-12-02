# ADR-230: Work stealing: a poll hands a connection back to the worker that ran its last round

English | [简体中文](230-work-stealing-home-worker.zh-CN.md)

Status: accepted (2026-12-03). Follow-up of ADR-226 and ADR-227: where the CPU of work stealing
goes against event loops at saturation, and what of it moves.

## Context

On gpu51 (Ryzen 7 7800X3D, 8 workers, 2 drivers) the HttpArena work-stealing entry serves
`baseline` about 5% slower than the event-loop entry (1.08M against 1.14M requests/s) and
`echo-ws` about 4% slower. A trace of both at saturation (`perf stat` on the server's cgroup,
the work-stealing trace counters) found:

- **No futex, no context switches, no migrations.** At saturation no worker parks or waits in
  the hub, so wake-ups cost nothing there.
- **+6% cycles per request** (about +1.0k in the kernel and +0.8k in user space) and +2.8%
  instructions. The kernel is 75–86% of the CPU in both modes.
- **Steals are rare** (under 0.1 per round). The jobs move another way: a poll puts all the
  connections it collects, about 35 at a time, on the polling worker's queue. Polls rotate
  between the workers, so a connection runs its next round on a different worker almost every
  request. Its socket, its state and the kernel's per-socket structures are in another core's
  caches each time, which the cycles (and not the instructions) show.
- For reference, aegon (io_uring) makes 1.0 system calls per request at `baseline` against
  akio's 1.88, and 0.03 against 1.87 at `echo-ws`. That is the backend's (ADR-220, ADR-224), not
  this ADR's.

## Decision

1. **A connection remembers its worker.** `RConn::worker` holds the index of the worker that
   ran its last round (`usize::MAX` before the first).
2. **A poll hands it back there while that worker is awake.** When a worker's poll collects a
   connection whose last worker is another one, and that worker is not idle, the round goes onto
   that worker's queue instead of the poller's. Else it stays with the poller, as before, and
   `after_poll` spreads the rest as ADR-226 does.
3. **Idle** is a per-worker flag (`Shard::idle`), set while the worker waits in a driver, in the
   hub, or parked. A worker that went idle between the check and the push may have looked at the
   queues before the job landed, so the poster checks the flag again after the push and wakes
   that worker (or kicks another); either the poster sees `idle`, or the worker's look after
   setting it sees the job.
4. Only rounds collected by a poll move. Wakes from other threads, timers, tasks and accepted
   connections are queued as before.

## Measurements

Same-run A/B on gpu51 against main, HttpArena entry `akio-steal` (work stealing, epoll, 8
workers, 2 drivers), server on CPUs 0-3,8-11, load generator on 4-7,12-15. Run 1: 3 rounds in
turned order; run 2 (with the variants below): 2 rounds. Medians of the rounds (run 2: means).
CPU per request from the cgroup's exact CPU time.

| | main | ADR-230 | change |
|---|---:|---:|---:|
| `baseline` 4096c req/s | 1.079M / 1.073M | 1.084M / 1.078M | +0.5% |
| `baseline` p99 | 8.45 / 7.61 ms | 4.57 / 5.13 ms | −33 to −46% |
| `pipelined` req/s | 7.86M / 7.81M | 7.99M / 7.89M | +1.0 to +1.7% |
| `latency-1m` mean | 0.141 / 0.153 ms | 0.123 / 0.147 ms | −4 to −13% |
| `latency-1m` p99 | 1.79 / 1.98 ms | 1.45 / 1.93 ms | −2 to −19% |
| `latency-10k` CPU per request | 10.45 / 10.32 µs | 10.45 / 10.44 µs | 0 to +1.2% |
| `echo-ws` 512c req/s | 1.261M / 1.261M | 1.274M / 1.256M | −0.4 to +1.0% |
| `echo-ws` 512c p99 | 0.805 / 0.818 ms | 0.577 / 0.650 ms | −20 to −28% |
| `echo-ws` 4096c req/s, p99 | 1.230M, 6.98 ms | 1.241M, 3.87 ms | +0.9%, −45% |
| `echo-ws` 16384c req/s | 1.017M / 1.010M | 1.043M / 1.029M | +1.9 to +2.6% |

The event-loop entry (code path unchanged) was the control: `baseline` 1.142M / 1.143M,
`echo-ws` 512c 1.322M / 1.322M.

skew-bench (work stealing `0:8`, 4 runs over the two A/Bs). Cases are
`conns depth work_µs heavy_conns heavy_work_µs`:

| case | throughput (vs main) | p50 | p99 |
|---|---:|---:|---:|
| 64 2 20 4 500 | **−5.4%** (218k → 206k) | 550 → 591 µs | 1536 → 1453 µs |
| 256 1 10 4 200 | −0.8% | 572 → 618 µs | 1418 → 962 µs |
| 12 4 50 0 0; 64 1 10 2 2000; 64 1 10 2 20000; 16 1 10 1 50000 | −0.3 to +0.5% | ±1 µs | −2 to −6% (one +1%) |

The regression is the heavy connections: four of them at 500 µs per request, each sent back to
its busy worker, wait there behind another one instead of going to the poller's queue, where an
idle worker could steal it.

**Variants tried and rejected.** Run 2 also measured a cap: hand the round back only while the
home worker's queue holds fewer than 1 (`v1`) or 4 (`v4`) jobs. Both gave up the gains (`baseline`
1.068M and 1.065M, below main; `echo-ws` 16384c 0.996M and 1.006M; `pipelined` p99 25 and 19 ms
against main's 15.8) and still lost 2.4% and 3.1% in the heavy skew-bench case. The gain comes
from keeping each connection on one worker, and a cap breaks that every time a poll returns more
than one connection to a worker.

## Consequences

- Saturated HTTP/1 and WebSocket loads gain 0.5–2.6% throughput, and their p99 falls by a fifth
  to a half, in both A/Bs. latency-1m's mean falls by 4–13%. CPU per request at light load
  (latency-10k) is flat or up 1%, within the runs' spread.
- A few heavy connections among light ones (skew-bench `64 2 20 4 500`) lose about 5% throughput.
  That load is what work stealing is for; ADR-226's hub and the steals still keep it within 6%
  of main. A trace of it, and a rule that sends a heavy connection's round to the poller, are
  left for later.
- Not traced after the change: how often a connection now changes worker.
- Event loops and the dedicated-poller mode are unchanged.
- `WorkerCtx` gains `me`, and `RConn` gains `worker`, both crate-private.
