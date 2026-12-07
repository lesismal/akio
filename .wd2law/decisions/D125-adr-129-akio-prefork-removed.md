---
id: D125
title: 'ADR-129: akio-prefork removed'
status: accepted
owner: lesismal
refs:
    - docs/adr/129-akio-prefork-removed.md
    - ADR-028
    - ADR-063
created_at: "2026-11-25T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:28+08:00"
updated_by: lesismal
---

## Context

akio-prefork (M6, optional) served one program from several worker processes: a supervisor re-executed the binary as workers, shared the listeners through SO_REUSEPORT or an inherited socket, restarted crashed workers, drained them on SIGTERM, swapped generations on SIGHUP, reloaded in place on SIGUSR1 (ADR-028) and, with Prefork::bpf_steering, kept one BPF steering program over every worker's sockets so a reload reset no connection (ADR-063).

## Decision

Delete akio-prefork, and with it everything that existed only for it. Each item was checked with a search of the workspace (crates, tests, examples, tools, fuzz targets, docs) and of akit; only items with no other user were removed.

## Consequences

- One crate fewer to build, test, document and publish; akio-sys has a smaller unsafe surface. - Removed public items (above) are a breaking change for any outside user; there is none known, and the workspace is before 1.0.0. The API snapshots of akio and akio-sys were regenerated. - Multi-process serving is not offered: run several processes behind a load balancer, or one engine with more I/O threads.
