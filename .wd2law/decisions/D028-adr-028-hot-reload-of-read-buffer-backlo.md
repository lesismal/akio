---
id: D028
title: 'ADR-028: Hot reload of read buffer, backlog, UDP idle timeout and I/O thread count'
status: accepted
owner: lesismal
refs:
    - docs/adr/028-hot-reload-buffers-backlog-threads.md
    - ADR-001
    - ADR-002
    - ADR-129
created_at: "2026-11-17T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

Engine::reload / Live (M6) changes the idle timeout, slow-callback settings, queue limit, high watermark, connection limit, shutdown timeout and log level without a restart. The read buffer, the listen backlog, the UDP idle timeout and the I/O thread counts were fixed at build time and reported in ReloadReport::ignored. Changing them meant a restart, or, under akio-prefork, a generation swap, which on Linux SO_REUSEPORT resets the connections queued on the old workers' sockets unless net.ipv4.tcp_migrate_req is set.

## Decision

### Settings (Config / Live)

## Consequences

- Additive public API: Config::retire_timeout, Live::{read_buffer, set_read_buffer, backlog, set_backlog, udp_idle_timeout, set_udp_idle_timeout, retire_timeout, set_retire_timeout}, LoopMetrics::retiring, Engine::{threads, set_threads}, akio_sys::set_backlog, akio-prefork Controller::reload_in_place, Supervisor::reload_in_place, Worker::{on_reload, reloads}, Status::in_place_reloads. Behaviour change: Engine::reload now applies read_buffer, backlog and udp_idle_timeout instead of reporting them ignored. - Hot path: unchanged except that the poll-token match tests a listener bit instead of…
