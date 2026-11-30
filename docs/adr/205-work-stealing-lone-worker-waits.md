# ADR-205: Work stealing: the last worker awake waits in the driver at once

English | [简体中文](205-work-stealing-lone-worker-waits.zh-CN.md)

Status: accepted (2026-11-30). Item 2 of the 2026-11-30 HttpArena report
([bench/results/httparena-2026-11-30](../../bench/results/httparena-2026-11-30/report.md), section 7).

## Context

The 2026-11-30 HttpArena run measured work stealing (ADR-104, the default) against event loops on
the same entry. Two of its findings concern how fast a worker reacts to readiness and what it costs
at light load:

- latency-10k (1024 connections, 10k requests/s): 11.69 µs of server CPU per request against 9.54
  (+22%), with the same latency.
- latency-1m (1024 connections, 1M requests/s): mean latency 1.50 ms against 240 µs, p99 12.0 ms
  against 3.55 ms, with the same CPU per request (7.76 against 7.79 µs).

The report asked to sweep `event_interval` (61 rounds) and `WorkStealingConfig::pollers` (one
driver behind a lock) at 1M requests/s, to count futex calls per request at 10k, and to fix what
the measurements point at with the smallest change: defaults or the wake/park path before the
stealing mechanism, and a Tokio-style LIFO slot only if load balance stays intact.

### What the measurements showed

gpu51, the HttpArena entry image, zrk as HttpArena runs it (1024 connections, 20 s, 8 threads on
CPUs 4-7,12-15; server on 0-3,8-11), host sysctls left as configured.

**Light load (10k requests/s), `perf stat` on the server process, per request:**

| | Work stealing | Event loops |
|---|---:|---:|
| `epoll_wait` | 1.88 | 1.00 |
| futex | 0.10 | 0.00 |
| context switches | 1.02 | 0.99 |
| `recvfrom` / `writev` | 1.00 / 1.00 | 1.00 / 1.00 |
| server CPU | 12.8 µs | 10.8 µs |

Futex wake-ups are not the cost: since ADR-104's second revision a request wakes no second
thread. The extra is what a worker does after its round: with nothing queued it polls the driver
without blocking (an `epoll_wait` and the driver's lock), spins 64 passes over every worker's
queue, and only then blocks in the driver's `epoll_wait`. At light load every other worker is
already parked or blocked in the driver, so neither the poll nor the spin can find anything that
the blocking wait would not return at once.

**1M requests/s:** the server is saturated (about 7.9 of its 8 CPUs, as in the arena run's 776%),
so latency is queueing at a utilisation near 1, and it swings between runs: the mean of the same
work-stealing build ranged from 1.7 to 34 ms across runs on one day, event loops from 8.5 to 23 ms
in the same windows. `AKIO_WORK_STEALING_TRACE=1` showed about 6,000 successful driver polls a
second, each handing about 165 ready connections to the polling worker's queue; 98% of rounds
waited over 100 µs in a queue, 20-30% over 1 ms. Tried, on one build with diagnostic switches,
alternating, 2-3 rounds each:

| Change at 1M requests/s | Result |
|---|---|
| `event_interval` 31 | mean 4.0-5.0 ms (61: 3.6-5.8 ms), no gain |
| `event_interval` 15 / 7 / 1 | mean 79-99 ms / 155-182 ms / 460 ms, rate ratio down to 0.95: each extra poll costs CPU a saturated server does not have |
| A non-blocking poll takes at most 61 (or 32) events, the rest stay in epoll's ready list | rate ratio 0.83: one driver behind a lock gives about 6k polls a second, so a cap starves the drain |
| A busy worker skips its periodic poll while its own queue holds 61 jobs or more (bounded at 4 intervals) | within noise |
| Two drivers | not rerun: ADR-104 measured worse tails (p99 0.57 against 0.39 ms, 2.2-2.5 against 1.5 ms) |

None of these touches the cause, which is CPU headroom: at a fixed 1M requests/s work stealing
and event loops spend the same CPU per request, and at 97% utilisation either one's mean latency
is set by noise. The 1.50 ms against 240 µs of the arena run is one draw of that noise; the
smaller changes above either cost CPU (and lose) or do nothing. A LIFO slot was not tried: it
serves wake chains between connections of one worker, and HTTP readiness has none; it would also
be a change to the stealing mechanism, which this ADR keeps.

## Decision

A worker that runs out of work first checks whether every other worker of its pool is idle:
parked (`sleeping`) or blocked in a driver's `epoll_wait` (`in_poll`). If so, it skips the
non-blocking poll and the spin and goes straight to the blocking poll (after one look at the
queues, which the blocking poll repeats under its own announcement). If the driver is taken (the
only other non-parked worker is blocked in it), the worker goes on as before: non-blocking poll,
spin, park.

Nothing else changes: `event_interval` stays 61, the spin 64, one driver per pool, stealing half
of a victim's queue, the wake rules of ADR-104.

Why it is safe: while every other worker is parked or in `epoll_wait`, the only producers of work
are the drivers and threads outside the pool. A driver's events are what the blocking poll
returns (at once, if any are ready). An outside poster (a `spawn_blocking` completion, a send
from another engine's thread) sees `in_poll > 0` and interrupts the wait through the driver's
eventfd, the path ADR-104 already uses when every idle worker is in `epoll_wait`. Under load some
worker is busy, the check fails, and the worker takes the old path, so the non-blocking poll that
was worth 7% on echo with 64 connections (ADR-104, second revision) stays where it pays.

## Consequences

- latency-10k: 11.6 µs of server CPU per request becomes 10.0 µs (event loops 9.54 µs in the
  arena run). p99 unchanged.
- latency-1m, baseline, async: unchanged within noise.
- Load balance unchanged (skewed-load check below).
- latency-1m's mean against event loops is not fixed: it needs less CPU per request, which is
  items 3 and 4 of the report (the H/1.1 small-request and pipelining paths), not scheduling.

## Measurements

gpu51 (Ryzen 7 7800X3D, 16 logical CPUs, Linux 7.0), 2026-11-30, one `quiet.sh` window, host
sysctls as configured (`SKIP_TUNE=true`, `rmem_max`/`wmem_max` 16 MiB, `lo` mtu 1500).

**HttpArena** (`scripts/benchmark.sh`, best of 3 per profile, 2 rounds with the order alternated):
`akio-stealb` is the arena run's `httparena-akio-steal` image (akio `4eedcbd6`), `akio-wsr` the
same entry built from this change.

| Profile | Before (r1 / r2) | After (r1 / r2) |
|---|---|---|
| latency-10k: CPU per request | 11.60 / 11.59 µs | **10.00 / 9.98 µs** (−14%) |
| latency-10k: p99 | 55 / 51 µs | 55 / 53 µs |
| latency-1m: CPU per request | 7.60 / 7.66 µs | 7.65 / 7.73 µs |
| latency-1m: p99 | 25.5 / 16.3 ms | 32.6 / 14.6 ms |
| latency-1m: mean of the 3 runs | 1.8-8.1 ms | 1.8-3.8 ms |
| baseline 4096c | 1.018M / 1.033M | 1.026M / 1.029M |
| async 32000c | 703k / 709k | 706k / 707k |

zrk alone with `perf stat` (same window): latency-10k server CPU 2.59 / 2.55 s → 2.36 / 2.23 s per
run (−11%); at 1M, means 25-34 ms before and 16-54 ms after: saturated, noise.

**Balance under skewed load** (`skew-bench`, server work stealing 8 workers 1 driver, 10 s, two
rounds each, alternating; CPU per worker thread from `/proc`):

| Case (conns, depth, work; heavy conns × work) | Requests/s before → after | p99 (light) before → after | Requests per connection min-max, after | Worker CPU s min-max (cv), after |
|---|---|---|---|---|
| 64, 2, 20 µs; 4 × 500 µs | 217.3k-217.5k → 217.3k-217.4k | 990-992 → 990-993 µs | 13.5k-35.5k (as before) | 10.98-10.99 (0.000) |
| 12, 4, 50 µs | 151.3k → 151.2k | 393-394 → 392-393 µs | 125.9k-126.1k | 10.99-11.00 (0.000) |
| 64, 1, 10 µs; 2 × 2000 µs | 352.4k-353.5k → 353.2k-353.5k | 286-289 → 286-287 µs | 4.6k-57.0k (the heavy two at 2 ms) | 10.84-10.86 (0.000) |
| 256, 1, 10 µs; 4 × 200 µs | 405.4k-406.2k → 405.3k-405.7k | 1175-1183 → 1164-1171 µs | 12.5k-16.0k | 10.71-10.77 (0.002) |

Every worker is busy for the whole run in both builds, no connection starves (the spread of
requests per connection is set by the heavy connections' work, the same in both builds) and no
tail grows.
