---
id: D001
title: 'ADR-001: Threading model'
status: accepted
owner: lesismal
refs:
    - docs/adr/001-threading-model.md
    - ADR-002
    - ADR-006
    - ADR-104
    - ADR-105
created_at: "2026-11-13T16:58:33+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:22+08:00"
updated_by: lesismal
---

## Decision

thread-per-core: every connection belongs to exactly one I/O thread for its whole life. New connections are spread over threads by SO_REUSEPORT (optionally steered by eBPF, ADR-006). Callbacks run inline on that thread.

## Consequences

- Handler state needs no lock and no Sync; ordering per connection is trivially preserved. - A slow callback delays its thread's other connections. Mitigations: documented non-blocking contract, explicit spawn_blocking (ADR-002/003), slow-callback detection with a configurable threshold. - Unlike fib (any idle worker runs a connection's next round), load balancing is by connection, not by round; hot connections cannot migrate. Accepted trade-off.
