---
id: D015
title: 'ADR-015: Pluggable metrics collectors'
status: accepted
owner: lesismal
refs:
    - docs/adr/015-metrics-collectors.md
    - ADR-005
created_at: "2026-11-16T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

The engine exports its own counters (Engine::metrics(), Prometheus text or JSON) and akio-http serves them with observe::metrics_handler(telemetry, Option<HttpMetrics>). Nothing else can be added to that endpoint: an application's own counters, or the statistics protocol crates already keep (QUIC ConnectionStats, TLS handshake outcomes, requests per HTTP version), need a second endpoint or a hand-written handler. The project takes no third-party dependencies (ADR-005), so the prometheus / metrics crates are not an option.

## Decision

A new module akio_core::metrics (re-exported as akio::metrics), dependency-free:

## Consequences

- Additive public API only (new module, new methods, new trait impls); existing output unchanged except one new family in HttpMetrics. - Collectors run while the registry lock is held for the list of collectors only (cloned out first), so a slow collector delays a scrape, not the engine. - Two collectors emitting the same family with the same labels produce duplicate samples; giving each registration distinct constant labels (register_collector(c, &[("server", "a")])) is the caller's job.
