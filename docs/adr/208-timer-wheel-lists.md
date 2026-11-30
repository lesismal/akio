# ADR-208: The timer wheel's slots as intrusive lists, and what per-request timers cost

English | [简体中文](208-timer-wheel-lists.zh-CN.md)

Status: accepted (2026-11-30). Item 6 of the 2026-11-30 HttpArena report
([bench/results/httparena-2026-11-30](../../bench/results/httparena-2026-11-30/report.md), section 7).

## Context

HttpArena's `async` profile sends `GET /delay/10` over 32,000 held connections; the entry
answers each one from a loop timer (`Context::after`, ADR-103). On 2026-11-30 work stealing
reached about 707k req/s, event loops 603k and viltrum 881k. The report asked what tens of
thousands of concurrent timers cost in the timer structures (arm, cancel, fire, wake), how the
firing spreads over the workers under work stealing, and whether a hierarchical wheel, batch
firing and no allocation per timer would make timers cheaper.

What the loops had:
- `akio-timer::Wheel`, already hierarchical (4 levels of 64 slots plus an overflow list), with
  each slot a `Vec<u32>` of slab indexes. Firing a tick took the slot's `Vec` and freed it, so a
  slot that gets *n* timers per revolution grew its vector again every 64 ticks. A cancelled timer
  stayed in its slot, and its slab entry stayed taken, until that slot came up: a per-request
  deadline cancelled after 5 ms but set 30 s out held its entry for 30 s, so the slab grew with
  the request rate times the deadline. `next_deadline` scanned up to 64 slots.
- `akio_core::timer::fire`, called on every work-stealing worker iteration, took the wheel's
  buffer of due jobs and dropped it whenever nothing was due (almost every call), so the next
  call that fired something grew a new one.
- Each timer is a `Box<dyn FnOnce()>`: one allocation per timer.

Measured first (gpu51, the HttpArena entry `akio-steal`, `async`, 2 s of `perf stat` and
`perf record` under the profile's load):
- **Spread**: work stealing ran every worker at 100% (the eight `akio-io-w*` threads 222 to 224
  ticks of 225 over the same 2.25 s). A timer fires on the worker that set it, and work stealing
  hands requests to workers by load, so the timers spread the same way: no imbalance to fix.
  Event loops ran all eight loops at 100% too.
- **Where the time goes**: 79% of the server's CPU is in the kernel (TCP over loopback,
  conntrack, AppArmor's socket checks, syscall entry and exit) for exactly one `recvfrom` and one
  `sendto` per request; 17% in akio. Of that, the timer code itself (`timer::fire` 0.31%, the
  wheel inlined into it and into `Context::after`) is under 0.5%, all allocation (`mi_malloc`,
  `mi_free`) about 0.3%, and reading the clock (`[vdso]`, `Timespec`) about 2.5%, of which the
  timers' share is two reads per request (`after` and `fire`).
- **The wheel alone** (`akio-timer`'s `wheel-bench` example): about 4 ns to arm a timer and
  fire it, with 4,000 pending; at 11 µs of CPU per request that is noise.
- **Event loops**: 581k req/s in the same conditions with 86% of the CPU in the kernel, about
  12.0 µs of kernel time per request against 9.2 µs under work stealing. A loop polls 1,000 to
  2,000 ready connections at a time (70 `epoll_wait` a second per loop) and fires its timers once
  per batch, about every 14 ms, so a 10 ms timer waits up to a batch longer. The longer cycle
  (32,000 connections / 581k = 55 ms against 46 ms) also costs TCP more: 3.06 segments per
  request on the wire against 2.81 (an acknowledgment of the request sent on its own before the
  late response).

So the timer structures are not what the profile measures; the kernel's per-request work is.

## Decision

1. **The wheel's slots are intrusive doubly linked lists through the slab** (`prev`, `next` and
   the list's location in each entry; a head and a tail per slot). Scheduling allocates nothing
   once the slab has grown to the number of timers pending; a cancel unlinks the entry and frees
   it at once, so the slab holds what is pending, not what was ever scheduled. Timers due on the
   same tick fire in the order they were scheduled (unless one of them came down from a higher
   level meanwhile; ties were in no particular order before).
2. **A bitmap per level** says which slots hold timers: `next_deadline` is O(1) (exact within
   level 0, the next 64-tick boundary otherwise, as before), and `advance` jumps from one occupied
   level-0 tick or 64-tick boundary to the next instead of stepping every tick.
3. **`timer::fire` keeps its buffer of due jobs** when nothing was due.
4. Not changed:
   - Timers fire inline, on the worker that set them, at the top of each worker iteration. Moving
     due timers into the worker's run queue (where another worker could steal them) would change
     how work is spread, which the maintainer wants left alone, and there is no imbalance to fix.
   - The `Box` per timer. Storing the closure inline needs `unsafe` (akio-core and akio-timer
     forbid it), and all allocation together is about 0.3% of the CPU here.
   - The clock reads. `after` must read the clock to never fire early, and `fire` cannot know
     whether a deadline passed without reading it. Reusing a read made earlier in the iteration
     would make timers fire later by however long the job ran.
   - No API changes.

## Consequences

- `akio-timer`'s `Wheel` API is unchanged. Every user of it gains the same thing: the epoll,
  kqueue, io_uring, UDP and work-stealing pollers' engine timers (idle, write, connect and
  handshake timeouts) and the loop timers. Memory per pending timer grows by 10 bytes (the links
  and the location), and stays bounded by what is pending.
- Microbenchmark (gpu51, `cargo run --release -p akio-timer --example wheel-bench`, pinned to one
  CPU, median of 5 passes, two rounds; ns per operation, old wheel / new wheel): arm 10 ticks out
  and fire, 4,000 pending: 4.1 / 4.7 (the links are written on schedule and on release); cancel
  and re-arm a 60 s timer among 32,000: 19.3 / 13.1; `next_deadline`: 1.1 / 0.8. Per-request
  deadlines (3,200 a tick, 30 s out, each cancelled 5 ticks later: 16,000 live, 3 runs
  alternating): 16.4 / 6.7 ns per deadline, and the old wheel's resident set grew by 573 MiB over
  16 million deadlines (every cancelled entry held until its slot, 30 s away) against 4 KiB.
  That pattern (a deadline per request, cancelled when the answer comes in time) is the one the
  loop timers' module docs suggest, and the bound it restores is rule 7's.
- HttpArena A/B (gpu51, same run, `akio-steal` at 4eedcbd6 against `akio-wsasync`, the same
  entry built from this change; 3 rounds, order alternating, each its own `quiet.sh` window;
  per-round ratios, median in bold): `async` 1.005 / 1.001 / 1.003 (**1.003**; 702k, 694k, 688k
  req/s against 706k, 695k, 690k), `baseline` 1.010 / 0.998 / 0.997 (**0.998**), `latency-10k`
  CPU per request 0.947 / 0.998 / 1.019 (**0.998**; 11.78 µs against 11.98 µs median), p99 equal.
  No measurable change end to end, as the profile predicted. docs/BENCHMARKS.md has the tables.
- Where `async` can still gain (not timers): the kernel's per-request work (one `recvfrom` and
  one `sendto`, both on loopback, with conntrack and AppArmor in the path) and the user-space
  request path around `Context::detach` (about 2%: sharing the request, boxing the parameters,
  the `Finish` it carries). On io_uring the receives go through the ring (ADR-103 measured that
  entry 28% faster than on epoll).
- For event loops (the second batch of the report's work): the same wheel change applies as
  is. What matters there is when timers fire: once per poll batch. Firing due timers every *n*
  events within a large batch, as a work-stealing worker does between jobs, would bound how late
  a timer can be by *n* events rather than by the whole batch.
