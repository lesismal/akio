---
id: D190
title: 'ADR-230: Work stealing: a poll hands a connection back to the worker that ran its last round'
status: accepted
owner: lesismal
refs:
    - docs/adr/230-work-stealing-home-worker.md
    - ADR-220
    - ADR-224
    - ADR-226
    - ADR-227
created_at: "2026-12-03T07:11:38+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:31+08:00"
updated_by: lesismal
---

## Context

On gpu51 (Ryzen 7 7800X3D, 8 workers, 2 drivers) the HttpArena work-stealing entry serves baseline about 5% slower than the event-loop entry (1.08M against 1.14M requests/s) and echo-ws about 4% slower. A trace of both at saturation (perf stat on the server's cgroup, the work-stealing trace counters) found:

## Decision

1. **A connection remembers its worker.** RConn::worker holds the index of the worker that ran its last round (usize::MAX before the first). 2. **A poll hands it back there while that worker is awake.** When a worker's poll collects a connection whose last worker is another one, and that worker is not idle, the round goes onto that worker's queue instead of the poller's. Else it stays with the poller, as before, and after_poll spreads the rest as ADR-226 does. 3. **Idle** is a per-worker flag (Shard::idle), set while the worker waits in a driver, in the hub, or parked. A worker that went idle…

## Consequences

- Saturated HTTP/1 and WebSocket loads gain 0.5–2.6% throughput, and their p99 falls by a fifth to a half, in both A/Bs. latency-1m's mean falls by 4–13%. CPU per request at light load (latency-10k) is flat or up 1%, within the runs' spread. - A few heavy connections among light ones (skew-bench 64 2 20 4 500) lose about 5% throughput. That load is what work stealing is for; ADR-226's hub and the steals still keep it within 6% of main. A trace of it, and a rule that sends a heavy connection's round to the poller, are left for later. - Not traced after the change: how often a connection now…
