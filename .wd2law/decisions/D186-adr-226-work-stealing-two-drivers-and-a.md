---
id: D186
title: 'ADR-226: Work stealing: two drivers and a hub that idle workers wait in'
status: accepted
owner: lesismal
refs:
    - docs/adr/226-work-stealing-driver-hub.md
    - ADR-104
created_at: "2026-12-02T20:20:39+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:31+08:00"
updated_by: lesismal
---

## Context

In the HttpArena rerun of 2026-12-02, work stealing held latency-1m (1M requests/s on 1024 HTTP/1 connections) at 7.37 µs of CPU per request, but with a mean latency of 1084 µs and a p99 of 9.4 ms; event loops answered in 162 µs. The fixed-rate score weighs the mean and the p99 at a quarter each, so work stealing scored about 70 of 100 against event loops' 97.

## Decision

1. **The hub.** In driver mode with more than one driver, the pool has one more epoll instance (kqueue on macOS), the hub, in which every driver's descriptor is registered edge-triggered for reads (EPOLLET, EV_CLEAR; an epoll descriptor is readable while it has events). An idle worker waits in the hub instead of in one driver. A driver that gets events wakes one waiter (epoll wakes waiting threads exclusively), which polls that driver without blocking. Any number of idle workers can wait; the parked-worker path and its 10 ms watch remain for a single driver. 2. **No event is lost to a busy…

## Consequences

- Work stealing's latency-1m mean and p99 come down to event loops' level; its CPU per request goes up by about 9% at 1M requests/s and by about 13% at 10k requests/s (9.16 → 10.37 µs): each wake from the hub is one epoll_wait more than a wake in a driver (the hub's, then the driver's). - Under saturation with a skewed load, throughput is the same or up to 4% higher, p50 lower, p99 up to 23% higher (two drivers). - An application that sets WorkStealingConfig::pollers keeps its count; with more than one, the hub serves them. pollers: 1 gives the behaviour before this ADR. - Dedicated pollers…
