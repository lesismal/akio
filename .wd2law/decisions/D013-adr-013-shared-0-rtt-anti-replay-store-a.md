---
id: D013
title: 'ADR-013: Shared 0-RTT anti-replay store and QUIC compatible version negotiation'
status: accepted
owner: lesismal
refs:
    - docs/adr/013-shared-anti-replay-and-compatible-vn.md
    - ADR-014
created_at: "2026-11-16T23:45:58+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

Two items were left open when TLS 1.3 early data and QUIC 0-RTT landed:

## Decision

### Anti-replay store (akio-tls)

## Consequences

- Public API (additive): akio-tls AntiReplayStore, MemoryAntiReplay, ServerConfigBuilder::anti_replay_store, ServerConfigBuilder::session_ticket_key; akio-quic ServerConfig::prefer_version. Snapshots in api/ updated. - A shared store makes replay protection as strong as the store's atomicity: a store that answers Ok(true) twice for one key (a non-atomic read-then-write, replication lag between regions) lets a replay through. A store per region with tickets per region avoids the lag. - A slow store slows down 0-RTT handshakes on that I/O thread; a failing store turns 0-RTT off, not the…
