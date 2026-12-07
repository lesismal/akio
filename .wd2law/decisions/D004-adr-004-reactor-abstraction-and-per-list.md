---
id: D004
title: 'ADR-004: Reactor abstraction and per-listener backends'
status: accepted
owner: lesismal
refs:
    - docs/adr/004-reactor-abstraction.md
    - ADR-130
created_at: "2026-11-13T16:58:33+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:22+08:00"
updated_by: lesismal
---

## Decision

Each backend implements an internal Reactor trait (accept, read, write, timer, wake, close). Protocol crates depend only on Conn/Handler. Listener::backend(..) selects the backend per listener; the Engine runs one I/O thread group per backend in use (size configurable per listener, default one per core). The logical pool, timers and buffer pool may be shared engine-wide.

## Consequences

- Mixed-backend engines are possible (e.g. io_uring HTTP + epoll RPC + DPDK UDP). - Borrowed reads keep all backends zero-copy; keeping data requires an explicit copy. - The trait is internal until 1.0 and may change; the public surface is Backend/Listener.
