# ADR-226: Work stealing: two drivers and a hub that idle workers wait in

English | [简体中文](226-work-stealing-driver-hub.zh-CN.md)

Status: accepted (2026-12-02). HttpArena 2026-12-02 rerun: work stealing's latency-1m mean.

## Context

In the HttpArena rerun of 2026-12-02, work stealing held latency-1m (1M requests/s on 1024
HTTP/1 connections) at 7.37 µs of CPU per request, but with a mean latency of 1084 µs and a p99
of 9.4 ms; event loops answered in 162 µs. The fixed-rate score weighs the mean and the p99 at a
quarter each, so work stealing scored about 70 of 100 against event loops' 97.

Work stealing in driver mode (ADR-104) had one *driver*: one epoll instance behind a lock that the
workers poll themselves. A trace of where the time goes (`AKIO_WORK_STEALING_TRACE=1`, with
counters added for the backlog at each poll, the steals and the time workers spend without a job)
showed, per second of latency-1m:

| | 1 driver | 8 drivers |
|---|---:|---:|
| queue wait (queued → run), mean | 493 µs | 8 µs |
| polls · jobs per poll | 6.8k · 138 | 243k · 3.7 |
| jobs queued over all workers at a poll | 559 (longest queue 235, shortest 5) | 0.1 |
| steals · jobs per steal | 64k · 18.6 | 638k · 1.4 |

The load generator holds one request in flight per connection, one every 1.024 ms per
connection. With one driver the pool settles in a second steady state: about 560 jobs stay
queued, so no worker runs dry, so the driver is polled only on the busy workers' interval (every
61 rounds, and most of those tries find the lock taken), so each poll collects about 140
connections into one queue, so the queues stay long. The connections fall behind their schedule
and send their next request as soon as the response comes, the load becomes closed-loop (latency
≈ 1024 / 1M ≈ 1 ms), and the backlog never drains. Polling more often (every 16 rounds),
spinning longer, skipping polls while the queue is full and spreading a poll's jobs over the
awake workers' queues each left the queue wait at 300–600 µs.

With one driver per worker the queues stay empty: small batches, polled by many workers at once.
But it broke load balance (skew-bench, the same counts of drivers against workers): an idle
worker blocks in one driver's `epoll_wait` and does not see another driver's events while that
driver's usual worker is in a long round (until a 10 ms watch timeout). Twelve connections at a
pipeline depth of 4 and 50 µs of work lost 9%; sixteen connections, one of them at 50 ms per
request, lost 19%.

## Decision

1. **The hub.** In driver mode with more than one driver, the pool has one more epoll instance
   (kqueue on macOS), the hub, in which every driver's descriptor is registered edge-triggered
   for reads (`EPOLLET`, `EV_CLEAR`; an epoll descriptor is readable while it has events).
   An idle worker waits in the hub instead of in one driver. A driver that gets events wakes
   one waiter (epoll wakes waiting threads exclusively), which polls that driver without
   blocking. Any number of idle workers can wait; the parked-worker path and its 10 ms watch
   remain for a single driver.
2. **No event is lost to a busy driver.** A waiter that finds the driver held by another worker
   marks it (`Driver::pending`) and tries once more; the holder polls it again after it lets go
   if the mark is set. An edge that comes after the holder's `epoll_wait` returned wakes another
   waiter.
3. **Timers.** The group's drivers share one clock. Each driver publishes the earliest deadline of
   its own loop (connect timers, accept backoff, drain ticks) at the end of every poll, next to
   the connection table's deadline it already published. A hub waiter waits until the earliest of
   them; a timer armed meanwhile earlier than the hub's deadline wakes its driver through its
   eventfd, which makes the driver readable in the hub and so wakes a waiter. On a timeout the
   waiter polls the drivers whose deadline has passed.
4. **Queued work.** A job queued from another thread while every idle worker waits in the hub
   wakes one through the hub's own waker (edge-triggered, so one waiter per wake), as it woke a
   worker blocked in a driver before. After a poll, `after_poll` wakes a hub waiter for each job
   the poll queued past the first (the polling worker runs the first), as it woke parked
   workers before: without that, a poll that collected 140 connections left them in one queue
   while the other workers slept in the hub, and the second steady state of the Context came
   back (a latency-1m mean of 0.95 ms in one round of the A/B below). Unlike parked workers,
   hub waiters are not woken for the first job when other workers are busy: a driver's next
   events wake one by themselves (waking for it cost 0.6 µs per request at latency-10k). It
   counts the workers waiting for events as idle, not only the parked ones (counting only
   parked ones woke a worker for the first job of every poll: latency-10k CPU per request
   doubled with 2 and 4 drivers).
5. **Polling a driver while busy.** A busy worker polls one driver in turn every
   `POLL_INTERVAL / drivers` rounds (61 / 2 = 30), so each driver is polled as often as a single
   one was.
6. **Two drivers by default** (`WorkStealingConfig::pollers` = 0 in driver mode: two, or one with a
   single worker), the maintainer's choice from the measurements below ("hub默认用2个驱动", the hub
   defaults to two drivers). Measured with the hub against one driver:

   | | 1 | hub, 2 | hub, 4 | hub, 8 |
   |---|---:|---:|---:|---:|
   | latency-1m mean | 1.32 ms | 0.25 ms | 0.15 ms | 0.19 ms |
   | latency-1m p99 | 12.7 ms | 2.9 ms | 2.3 ms | 2.5 ms |
   | latency-1m CPU per request | 7.28 µs | 7.87 µs | 7.99 µs | 7.99 µs |
   | baseline req/s | 1.062M | 1.059M | 1.042M | 1.036M |
   | skew-bench throughput, against 1 driver | 1 | 1.002–1.043 | 1.001–1.042 | 0.992–1.041 |
   | skew-bench saturated p99, against 1 driver | 1 | 1.02–1.22 | 1.10–1.37 | 1.08–1.59 |

   (gpu51, HttpArena entry of 2026-12-02, 8 workers, 2 rounds; latency-10k's CPU per request was
   measured before the change of item 4 for 2 and 4 drivers and is in the A/B below.) Under
   saturation, more drivers give a lower p50 but a higher p99: a busy worker's poll of one driver
   serves that driver's connections before older ones of another, so the order of service drifts
   from the order of arrival, more so the more drivers there are. Two drivers keep that drift
   and baseline closest to one driver while leaving the second steady state of the Context: three
   repeated latency-1m runs with two drivers all stayed at 0.19–0.28 ms. Before the wake of hub
   waiters in item 4, two of eight runs with two drivers fell back to about 0.7–1.0 ms; with it,
   six of six stayed at 0.16–0.36 ms (below). If it shows again, four drivers is the next
   choice.
7. **Stopping.** A worker that stops wakes the hub once more before it leaves: epoll wakes
   one waiter per wake, so a single wake at shutdown left the others asleep in the hub and
   `Engine::wait` never returned (kqueue wakes them all, so macOS did not show it).
8. **akio-sys**: `Poller::share` (another handle on the same instance with its own event buffer,
   so several threads can wait on one instance), `Poller::as_raw_fd`, `Poller::add_edge_read`
   (an only-readable descriptor such as another poller or a waker, edge-triggered) and
   `Waker::new_edge`.

## Same-run A/B against main

gpu51, the HttpArena entries of 2026-12-02, 8 workers, in one quiet window each.

The final code, against main and against the variant that wakes a hub waiter for every job
a poll queued (3 rounds in turned order; CPU per request from the cgroup's exact CPU time):

| | main | wake for every job | **final** (past the first) |
|---|---:|---:|---:|
| latency-1m mean | 0.78–1.04 ms | 0.17–0.26 ms | **0.16–0.36 ms** |
| latency-1m p99 | 4.4–9.9 ms | 1.7–2.4 ms | **2.2–3.4 ms** |
| latency-1m CPU per request | 7.29–7.32 µs | 7.96–7.98 µs | **7.95–7.98 µs** |
| latency-10k CPU per request | 9.09–9.23 µs | 10.76–10.78 µs | **10.21–10.47 µs** |
| latency-10k p99 | 51–55 µs | 59–61 µs | **58–59 µs** |
| baseline req/s (1 round) | 1.064M | 1.063M | **1.061M** |

skew-bench, the final code with 2 drivers against 1 (8 workers, 2 rounds):

| case (conns, depth, µs, heavy conns, heavy µs) | throughput | p50 | p99 |
|---|---:|---:|---:|
| 64, 2, 20, 4, 500 | 1.001 | 568 → 548 µs | 1514 → 1534 µs |
| 12, 4, 50, 0, 0 | 1.003 | 318 → 316 µs | 390 → 426 µs |
| 64, 1, 10, 2, 2000 | 1.039 | 178 → 168 µs | 290 → 338 µs |
| 256, 1, 10, 4, 200 | 1.029 | 664 → 575 µs | 1157 → 1422 µs |
| 64, 1, 10, 2, 20000 | 1.041 | 184 → 172 µs | 290 → 324 µs |
| 16, 1, 10, 1, 50000 | 1.033 | 38 → 37 µs | 50 → 52 µs |

Every HttpArena profile but HTTP/3, main against the hub before the wake of hub waiters in
item 4 (2 rounds in turned order; req/s, mean of the rounds):

| profile | conns | main | hub | |
|---|---:|---:|---:|---:|
| baseline | 4096 | 1.066M | 1.058M | −0.7% |
| pipelined | 4096 | 7.85M | 7.83M | −0.2% |
| limited-conn | 4096 | 849k | 853k | +0.5% |
| async | 32000 | 705k | 690k | −2.1% |
| json-comp | 4096 / 16384 | 335k / 321k | 325k / 315k | −2.8% / −1.7% |
| json-tls | 4096 | 445k | 440k | −1.1% |
| static-tls | 1024 | 332k | 327k | −1.5% |
| 8gbit | 512 | 49.5k | 49.5k | 0 |
| baseline-h2 | 256 / 1024 | 6.64M / 6.41M | 6.63M / 6.44M | −0.2% / +0.4% |
| static-h2 | 256 / 1024 | 778k / 776k | 782k / 770k | +0.4% / −0.7% |
| baseline-h2c | 256 / 1024 / 4096 | 7.05M / 6.83M / 6.26M | 7.05M / 6.83M / 6.22M | 0 / 0 / −0.6% |
| json-h2c | 1024 / 4096 | 1.96M / 1.94M | 1.97M / 1.93M | +0.5% / −0.5% |
| unary-grpc | 256 / 1024 | 3.16M / 3.04M | 3.15M / 3.04M | −0.3% / +0.2% |
| unary-grpc-tls | 256 / 1024 | 3.06M / 2.90M | 3.06M / 2.89M | 0 / −0.4% |
| echo-ws | 512 / 4096 / 16384 | 1.13M / 1.22M / 1.02M | 1.24M / 1.20M / 0.99M | +9.9% / −0.8% / −3.7% |
| echo-ws-pipeline | 512 / 4096 / 16384 | 16.2M / 17.5M / 14.9M | 18.1M / 17.4M / 14.6M | +11.7% / −0.7% / −2.0% |
| echo-ws-limited | 512 / 4096 | 819k / 831k | 841k / 822k | +2.7% / −1.1% |

In that run the hub's latency-1m mean was 0.26 ms in one round and 0.95 ms in the other (main
2.80 and 0.90 ms), the fall-back that the wake of item 4 removed. Its p99 at 4096 and more
connections came down on most profiles (echo-ws at 16384: 45.5 → 25.6 ms; latency-1m: 20.7 →
3.9 ms). Event loops, which this ADR does not change, measured as a control: baseline −1.0%,
pipelined +0.3%, latency-10k 9.30 → 9.21 µs per request.

## Consequences

- Work stealing's latency-1m mean and p99 come down to event loops' level; its CPU per request
  goes up by about 9% at 1M requests/s and by about 13% at 10k requests/s (9.16 → 10.37 µs):
  each wake from the hub is one `epoll_wait` more than a wake in a driver (the hub's, then the
  driver's).
- Under saturation with a skewed load, throughput is the same or up to 4% higher, p50 lower,
  p99 up to 23% higher (two drivers).
- An application that sets `WorkStealingConfig::pollers` keeps its count; with more than one, the
  hub serves them. `pollers: 1` gives the behaviour before this ADR.
- Dedicated pollers (`AKIO_WORK_STEALING_POLLERS=dedicated`) are unchanged.
- The trace (`AKIO_WORK_STEALING_TRACE=1`) prints two more lines: the total queue wait, blocking
  polls and the gaps between polls; and the backlog at each poll, steals, and the time workers
  spend spinning, parked and waiting for events.
- Not measured beyond 8 workers. With many more workers the batches per poll grow with the
  request rate; `pollers` can be raised for such hosts.
- Tests: `hub_waiters_serve_every_driver_and_its_timers` (data on both drivers and the idle
  timers fire with every worker idle in the hub; it fails without the hub's deadline),
  `hub_waiters_all_stop` (a shutdown with 8 workers idle in the hub returns; it fails without
  item 7 on Linux), and the existing `one_worker_polls_every_driver` now runs through the hub.
