---
id: D187
title: 'ADR-227: Work stealing: the driver count, configurable and derived from the worker count'
status: accepted
owner: lesismal
refs:
    - docs/adr/227-work-stealing-driver-count.md
    - ADR-226
created_at: "2026-12-02T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:31+08:00"
updated_by: lesismal
---

## Context

ADR-226 gave work stealing in driver mode two drivers by default, with idle workers waiting in a hub over them, and one with a single worker. That count was chosen at 8 workers on gpu51. It was the same on every machine. WorkStealingConfig::pollers already set it, but had no environment variable, and it could exceed the worker count. A driver beyond the workers is polled only on the busy workers' interval while the hub serves it, so such a count costs without helping.

## Decision

1. **The setting.** WorkStealingConfig::pollers (akio and akio-epoll) stays the setting. When it is 0 (the default), AKIO_WORK_STEALING_DRIVERS sets the count if it holds a positive number; else the default below applies. The count is clamped to 1..=workers. One driver runs without a hub, as before ADR-226. Dedicated pollers (AKIO_WORK_STEALING_POLLERS=dedicated) keep their own default. 2. **The default: one driver per four workers, at least one and at most eight** (clamp(workers / 4, 1, 8)). The worker count defaults to the CPUs the process may use: available_parallelism, which counts the…

## Consequences

- At 8 workers (gpu51's HttpArena entries) nothing changes: 2 drivers, as in ADR-226. The sweep's 8-worker rows are those of the code that lands. - With 2 to 7 workers the default goes from 2 drivers to 1: about 9–12% less CPU per request at 10k requests/s, and a lower p99 under a skewed saturating load, in the sweep's same-run rows. - With 12 workers or more the default grows past 2 (3 at 12, 4 at 16, 8 from 32). This is extrapolated from 8 workers and from skew-bench at 16, not measured on a larger host. - An application's pollers above its workers is now clamped to them. The test…
