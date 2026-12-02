# ADR-227: Work stealing: the driver count, configurable and derived from the worker count

English | [简体中文](227-work-stealing-driver-count.zh-CN.md)

Status: accepted (2026-12-02). Follow-up of ADR-226, at the maintainer's request ("把 akio 的驱动数量也做成可配置、默认值根据系统CPU数量等规格进行计算": make the driver count configurable, with a default computed from the CPU count and the machine's other specifications).

## Context

ADR-226 gave work stealing in driver mode two drivers by default, with idle workers waiting in
a hub over them, and one with a single worker. That count was chosen at 8 workers on gpu51. It
was the same on every machine. `WorkStealingConfig::pollers` already set it, but had no
environment variable, and it could exceed the worker count. A driver beyond the workers is
polled only on the busy workers' interval while the hub serves it, so such a count costs
without helping.

## Decision

1. **The setting.** `WorkStealingConfig::pollers` (akio and akio-epoll) stays the setting. When
   it is 0 (the default), `AKIO_WORK_STEALING_DRIVERS` sets the count if it holds a positive
   number; else the default below applies. The count is clamped to 1..=workers. One driver runs
   without a hub, as before ADR-226. Dedicated pollers (`AKIO_WORK_STEALING_POLLERS=dedicated`)
   keep their own default.
2. **The default: one driver per four workers, at least one and at most eight**
   (`clamp(workers / 4, 1, 8)`). The worker count defaults to the CPUs the process may use:
   `available_parallelism`, which counts the CPU affinity mask and, on Linux, the cgroup's CPU
   quota. So a container limited to 4 CPUs on a 64-CPU host gets 4 workers and 1 driver. At 8
   workers the rule gives 2, the maintainer's choice in ADR-226.

   | CPUs the process may use (= workers) | 1 | 2 | 4 | 8 | 12 | 16 | 32 | 64 | 128 |
   |---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
   | drivers | 1 | 1 | 1 | 2 | 3 | 4 | 8 | 8 | 8 |

   NUMA is not an input. gpu51 has one node, so nothing was measured there, and a driver serves
   whichever worker polls it.
3. **From a sweep.** gpu51 (Ryzen 7 7800X3D, 8 cores, 16 threads, one NUMA node) ran the HttpArena
   entry with its server confined by `taskset` to 2, 4 or 8 CPUs, so that the default worker count
   is that number. Each worker count ran with 1, 2, 4 and 8 drivers (up to the workers), 2 rounds
   in turned order in one quiet window. skew-bench ran 2, 4, 8 and 16 workers on the server's 8
   CPUs. Means of the rounds; CPU per request from the cgroup's exact CPU time:

   | workers | drivers | latency-1m mean | latency-1m p99 | latency-10k CPU/req | baseline req/s | skew-bench throughput (vs 1 driver) | skew-bench p99 (vs 1 driver) |
   |---:|---:|---:|---:|---:|---:|---:|---:|
   | 2 | **1** | 6.32 s * | 12.5 s * | **8.92 µs** | **362k** | 1 | 1 |
   | 2 | 2 | 6.34 s * | 12.5 s * | 9.76 µs | 360k | 0.969–1.035 | 0.99–1.10 |
   | 4 | **1** | 2.68 s * | 5.32 s * | **9.16 µs** | **724k** | 1 | 1 |
   | 4 | 2 | 2.76 s * | 5.43 s * | 10.39 µs | 715k | 0.999–1.021 | 1.08–1.23 |
   | 4 | 4 | 2.73 s * | 5.38 s * | 10.38 µs | 712k | 0.998–1.034 | 1.14–1.79 |
   | 8 | 1 | 1.04 ms | 7.9 ms | **9.31 µs** | **1.072M** | 1 | 1 |
   | 8 | **2** | **0.16 ms** | **2.0 ms** | 10.45 µs | 1.066M | 1.002–1.044 | 1.01–1.22 |
   | 8 | 4 | 0.16 ms | 2.3 ms | 10.52 µs | 1.040M | 1.001–1.042 | 1.09–1.38 |
   | 8 | 8 | 0.19 ms | 2.8 ms | 10.58 µs | 1.035M | 0.986–1.040 | 1.07–1.61 |
   | 16 † | 1 | | | | | 1 | 1 |
   | 16 † | 2 | | | | | 0.988–1.095 | 0.77–2.62 |
   | 16 † | **4** | | | | | 0.986–1.098 | 0.93–2.74 |
   | 16 † | 8 | | | | | 0.953–1.091 | 1.02–2.81 |

   \* Saturated: 2 and 4 workers serve about 365k and 730k of latency-1m's 1M requests/s. The
   latency is the backlog's, and it is the same for every driver count.
   † Oversubscribed: 16 workers on the server's 8 CPUs. skew-bench only; HttpArena's server
   cannot get more than 8 CPUs on gpu51 without sharing the load generator's.

   - **Up to 4 workers, one driver.** It is cheapest at latency-10k (0.8–1.2 µs per request less)
     and fastest at `baseline`. Its skew-bench p99 is lowest: with 4 workers, 2 drivers were
     1.08–1.23× and 4 were up to 1.79×. With 2 or 4 workers latency-1m is saturated whatever
     the count, so the second steady state of ADR-226 (a backlog nobody drains below
     saturation) did not show; it needs more workers than the request rate keeps busy.
   - **At 8 workers, two.** One driver falls into ADR-226's steady state (latency-1m 1.04 ms).
     Four and eight drivers add no latency over two but cost `baseline` (−2.4%, −2.9%) and
     skew-bench p99 (up to 1.38×, 1.61×).
   - **At 16 workers**, skew-bench gains up to 9.8% throughput with 2–8 drivers, and the p99 ratios
     are noise from oversubscription (0.77–2.81×). The rule's 4 keeps the 4 workers per driver
     that the measured shapes favoured.
   - **Beyond 16, not measured.** The cap of 8 bounds the hub's fan-in and the polls a busy
     worker makes in turn (`POLL_INTERVAL / drivers`; 61 / 8 = 7 rounds). A larger host can set
     `pollers` or `AKIO_WORK_STEALING_DRIVERS`.

## Consequences

- At 8 workers (gpu51's HttpArena entries) nothing changes: 2 drivers, as in ADR-226. The
  sweep's 8-worker rows are those of the code that lands.
- With 2 to 7 workers the default goes from 2 drivers to 1: about 9–12% less CPU per request at
  10k requests/s, and a lower p99 under a skewed saturating load, in the sweep's same-run rows.
- With 12 workers or more the default grows past 2 (3 at 12, 4 at 16, 8 from 32). This is
  extrapolated from 8 workers and from skew-bench at 16, not measured on a larger host.
- An application's `pollers` above its workers is now clamped to them. The test
  `one_worker_polls_every_driver` (2 drivers, 1 worker) became
  `dials_on_every_driver_are_served` (2 drivers, 2 workers).
- New test `drivers_are_clamped_to_the_workers` checks the clamp and the rule's values.
