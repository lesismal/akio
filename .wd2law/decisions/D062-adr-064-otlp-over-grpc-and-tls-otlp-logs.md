---
id: D062
title: 'ADR-064: OTLP over gRPC and TLS, OTLP logs, span events and links, exemplars, export retry'
status: accepted
owner: lesismal
refs:
    - docs/adr/064-otlp-grpc-tls-logs-events-exemplars.md
    - ADR-005
    - ADR-020
created_at: "2026-11-20T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:25+08:00"
updated_by: lesismal
---

## Context

ADR-020 added push export (akio-export: OTLP/HTTP and StatsD from one background thread) and left five gaps in DEV-PLAN (the ADR-020 entry of M6): OTLP over gRPC, TLS to the collector, OTLP logs, span events and links, and exemplars. It also chose to drop failed pushes rather than retry them. Since then the workspace gained its own gRPC client (akio-grpc on akio-http's HTTP/2 client), TLS stack (akio-tls) and protobuf runtime (akio-protobuf), so none of these needs a third-party crate (ADR-005). The constraints are unchanged: nothing is exported from an I/O thread (docs/rules.md rule 1),…

## Decision

### Span events and links (akio-log)

## Consequences

- Additive public API in akio-log, akio-core, akio-http and akio-export (fields of #[non_exhaustive] structs, new types, methods and constants); the API snapshots only grow. - Behaviour change in akio-export: failed pushes are retried with backoff (previously dropped), https:// endpoints are accepted (previously an error). ExporterBuilder::retry(.., .., Duration::ZERO) restores dropping failed batches (the collector is still backed off). - With everything off, nothing changed on the hot paths: a disabled span or log statement is the same atomic load (same-run A/B 0.994–1.009,…
