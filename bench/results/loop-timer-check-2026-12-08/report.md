# M15-T51: what the in-batch timer check of the event loops costs

2026-12-08, the benchmark host (Ryzen 7 7800X3D, 16 threads, Linux 7.0.0-44), akio `a9385326`
(main). The question: ADR-216 makes the event loops call `akio_core::timer::fire()` after every
`TIMER_CHECK_EVENTS` = 64 events of a poll batch. Does that check cost measurable time, and does
a change to it win?

**Answer: the check costs nothing measurable, and no change wins. Nothing changed in the code.**

## Setup

Two builds of `http-bench` (akio-http's benchmark server, with a `/delay/:ms` route added for
the run: the reply waits on a loop timer, `Context::after`, as HttpArena's `async` does):

- `b`: main as it is.
- `n`: the in-batch check off (`TIMER_CHECK_EVENTS = usize::MAX` in `akio-epoll` and `akio-uring`,
  so loop timers fire only after the batch, as before ADR-216). That is an upper bound on what the
  check can cost.

Server: 4 event loops pinned to CPUs 0-3. Load: `h2load --h1 -t 8` on CPUs 4-11. Scenarios:

| | requests | connections | loop timers |
|---|---|---:|---|
| `plain` | `GET /plaintext` | 4,096 | none: the check is a thread-local test |
| `pend` | `GET /plaintext` | 4,096, plus 512 parked on `GET /delay/600000` (CPUs 12-13) | 512 pending, none due: every check reads the clock and advances the wheel |
| `async` | `GET /delay/10` | 16,384 | due within batches (about 1,040 events per `epoll_wait`, one every 12 ms per loop) |

Every run took `/root/bench.lock` exclusively. A/B: a fresh server per run, 1 s warm-up, 10 s
runs, the order alternated every round ([tools/ab.sh](tools/ab.sh), built by
[tools/build.sh](tools/build.sh)). Two sets: rounds 1-6 for all five scenarios
([raw/ab](raw/ab/ab.tsv)), then rounds 7-12 for `async` only ([raw/ab2](raw/ab2/ab.tsv)).
Then two diagnostics: perf counters, TCP segments and a profile of 15 s `async` runs
([tools/prof.sh](tools/prof.sh), [raw/prof](raw/prof)), and 30 s `async` runs on epoll
sampled every second ([tools/series.sh](tools/series.sh), [raw/series](raw/series)).

The host was not quiet. The kind cluster ran (it restarted at 03:58, during the first set), and
another session reported a PGO build of its own at 04:02, while the first set ran. Only same-run
ratios are reported. Six runs of the first set got no connection: the host's ephemeral ports span
1024-65535, so a leftover client socket could hold the server's port. Those rounds are left out
of the pairs; `ab.sh` now starts the server again on the next port when it did not come up, and
the second set lost no run.

## Results

`n` / `b`, req/s, median of the rounds with both runs; server CPU-µs per request from
`/proc/<pid>/stat`:

| Scenario | rounds | `b` req/s (median, range) | `n` req/s (median, range) | `n` / `b` | per round | CPU-µs/req `b` / `n` |
|---|---:|---|---|---:|---|---|
| plain, epoll | 6 | 571,641 (565,590-573,372) | 571,230 (564,999-571,975) | **0.999** | 0.989-1.004 | 7.01 / 7.02 |
| pend, epoll | 5 | 569,874 (567,914-571,942) | 570,435 (564,735-577,003) | **1.000** | 0.991-1.009 | 7.03 / 7.03 |
| pend, io_uring | 4 | 611,942 (607,804-614,596) | 606,476 (604,516-614,597) | 0.991 | 0.984-1.011 | 6.54 / 6.60 |
| async, epoll | 11 | 337,398 (335,096-346,197) | 381,258 (335,815-401,816) | 1.120 | 0.982-1.191 | 11.94 / 10.58 |
| async, io_uring | 10 | 375,913 (339,079-387,093) | 375,210 (349,589-390,196) | 1.007 | 0.971-1.048 | 10.22 / 10.37 |

What the check costs:

- **No loop timers (`plain`)**: 0.999, CPU per request 1.001. The check is a thread-local test
  every 64 events.
- **Timers pending, none due (`pend`)**: every check reads the clock and advances the wheel.
  epoll 1.000 with the same CPU per request; io_uring 0.991, within its rounds' spread
  (0.984-1.011). At about 1,040 events per batch, that is 16 clock reads per batch against
  about 7 µs of work per event: under 0.01% by arithmetic, below what a run can resolve.
- **Profile**: `akio_core::timer::fire` is not among the 60 hottest symbols of either build on
  `async` (each of those is at least 0.4%); the loop's own `run` is 0.62% (`b`) and 0.67% (`n`)
  ([raw/prof/epoll-b.top](raw/prof/epoll-b.top), [epoll-n.top](raw/prof/epoll-n.top)).

`async` on epoll is not a cost of the check: it is the timing it changes. `b` held 330-346k req/s
in every run of the day: 12 A/B runs, two 15 s and two 30 s runs. `n` settled at a different
level from run to run: in its 11 A/B runs 381-383k five times, 399k and 402k twice, 336-363k
four times; 318.5k in both 15 s runs
(0.95 of `b`, against 335k), 307-321k and 320-329k in the two 30 s runs (0.958 and 0.997 of the
`b` runs next to them). Each run held its level steadily ([raw/series](raw/series/series.txt)),
so `n` changes between runs, not within them. Per request the two builds do the same work where
it was counted (15 s runs, [raw/prof](raw/prof)): 3.05 (`b`) and 3.02 (`n`) TCP segments out,
1.97 and 1.94 system calls, and about 1,040 and 1,055 events per `epoll_wait`. With the server
saturated (4.0 CPUs in both), what moves the rate is how the 16,384 connections' cycles line up
with the batches: without the check, the phase where all of a batch's timers fire after it,
and their replies leave together, sometimes runs cheaper per request and sometimes not. With
the check, timers run within 64 events of falling due and the rate does not move.

io_uring `async`: 1.007, rounds 0.971-1.048; the 15 s runs gave 357-360k (`b`) against
350-357k (`n`).

## Decision

Nothing to change:

- The check has no cost that a run can show, with or without pending timers, on either backend.
- Removing it (`n`) is not a win. Its `async` rate on epoll depends on how the run settles,
  0.95-1.19 of main (0.95 in the 15 s runs, 0.958 and 0.997 in the 30 s ones), while main
  is stable. The reference stays HttpArena's same-run A/B behind
  ADR-216 (gpu51, 32,000 connections, every core), where the check gave `async` +7.9% in each
  of three rounds.
- A larger or smaller interval would only move the same trade: fewer checks save nothing
  measurable, and more checks fire timers a few microseconds earlier, which ADR-216 already
  judged not to matter for millisecond timers.

## Left

Event loops still trail work stealing and viltrum on `async` (DEV-PLAN section 4); ADR-216's
addendum puts what remains on the backend (io_uring event loops: 0.90 of viltrum), not on the
timer path.
