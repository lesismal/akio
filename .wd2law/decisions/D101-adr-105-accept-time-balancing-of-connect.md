---
id: D101
title: 'ADR-105: Accept-time balancing of connections over a listener''s threads'
status: accepted
owner: lesismal
refs:
    - docs/adr/105-accept-time-balancing.md
    - ADR-001
    - ADR-006
    - ADR-088
created_at: "2026-11-23T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:27+08:00"
updated_by: lesismal
---

## Context

A TCP listener on Linux binds one SO_REUSEPORT socket per I/O thread and the kernel hashes each new connection to one of them (ADR-001); the connection then lives on that thread. The hash is even only on average. HttpArena's latency-1m profile paces 1024 keep-alive connections at a fixed 1M requests/s (zrk, about 977 requests/s on every connection) against 8 I/O threads, about 92% of what the server can do closed-loop (1.09M). Measured on gpu51 (Ryzen 7800X3D, server cpuset 0-3,8-11) with the engine's own counters (Engine::metrics, LoopMetrics::open, reads, loop iterations) and per-thread CPU…

## Decision

1. **A connection may be handed to another thread of its listener once, at accept time, before anything is read from it.** on_open and every later callback run on the receiving thread, so ADR-001 still holds: a connection belongs to one thread for its whole life; only the choice of that thread changes. 2. **The rule** (akio_core::balance): a thread that accepts a connection while it holds more than 2 + min / 32 connections above the thread with the fewest hands it to that thread. A thread's load is its open connections plus those handed to it and not opened yet (LoopStats::load; the hand-off…

## Consequences

- The connections of one listener are spread within the slack whatever the kernel's hash did; thread-per-core, lock-free handler state and per-connection ordering are unchanged. - An accept on an over-share thread costs one cross-thread wake-up of the target (a command and an eventfd write) and a read of every active thread's counters (a read lock on the roster). Threads that are even pay only the counter reads. - The kernel's choice of thread is no longer final, so locality the kernel chose (the CPU that received the SYN) can be lost; that is why steering and incoming_cpu keep Kernel. -…
