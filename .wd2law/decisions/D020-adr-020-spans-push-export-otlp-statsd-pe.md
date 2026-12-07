---
id: D020
title: 'ADR-020: Spans, push export (OTLP, StatsD), per-route HTTP labels and HTTP/2 gauges'
status: accepted
owner: lesismal
refs:
    - docs/adr/020-spans-and-push-export.md
    - ADR-005
    - ADR-015
    - ADR-064
created_at: "2026-11-17T23:49:21+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

ADR-015 gave the engine pluggable collectors served by a Prometheus scrape, and left four gaps listed in DEV-PLAN (M6 "production", the akio-log entry): there were no spans (akio-log has records only; "tracing feature" was an open item), no push export (StatsD, OTLP), HTTP metrics had no per-route labels (a cardinality policy was needed), and HTTP/2 had no connection or stream gauges beyond per-version request counts. The libraries take no third-party dependency (ADR-005), the I/O threads never block (docs/rules.md rule 1), queues are bounded (rule 7) and the hot path takes no global lock and…

## Decision

### Spans in akio-log, no tracing bridge

## Consequences

- Additive public API in akio-log, akio-core, akio-http (H2Config gains a field; it is #[non_exhaustive], so only struct literals inside the crate change) and a new crate. - With everything off, the request path adds one atomic load (spans), one pointer store (route) and two well-predicted branches: no measurable change (docs/BENCHMARKS.md, "Observability overhead"). Switched on: H2Stats free, per-route labels ~0.5%, spans 12% at 1% sampling and 46% at 100% sampling with export on 4.6M pipelined requests/s. - A tracer is per process: one exporter with traces per process. - Not done: OTLP over…
