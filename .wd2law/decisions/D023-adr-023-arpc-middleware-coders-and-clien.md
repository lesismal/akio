---
id: D023
title: 'ADR-023: arpc middleware, coders and client pools'
status: accepted
owner: lesismal
refs:
    - docs/adr/023-arpc-middleware-coders-pools.md
    - ADR-005
created_at: "2026-11-17T23:28:25+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

akio-arpc spoke Go arpc's wire format (calls, notifies, streams, broadcast, reconnect) but lacked three things Go arpc applications rely on (DEV-PLAN M4, "not done"):

## Decision

Additive API in akio-arpc (one new CallError variant; the enum is #[non_exhaustive]):

## Consequences

- Additive API; existing programs unchanged except that more than 65536 calls pending on one connection now fail with Overloaded (raise it with max_pending_calls). - Same-run A/B on gpu51 (arpc-bench 8 64 5 64, 10 alternating rounds, medians): main 8.37M calls/s, this change without middleware 8.22M (0.98x), with one pass-through middleware 8.22M (1.00x of no middleware); round-to-round spread is about 4%, so these are within noise. perf stat per call: user instructions 4963 → 5034 (+1.5%, the pending bound and the coder and heartbeat checks) and +40 per middleware; cycles per call unchanged…
