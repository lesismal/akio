---
id: D002
title: 'ADR-002: Conn handle and lock model'
status: accepted
owner: lesismal
refs:
    - docs/adr/002-conn-lock-model.md
created_at: "2026-11-13T16:58:33+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:22+08:00"
updated_by: lesismal
---

## Decision

Conn<H> is a Clone + Send + Sync handle over Arc<ConnInner>. ConnInner holds a generation id, the owner loop's wake channel, atomic state bits, and a Mutex<WriteState> (send queue, cork, watermark, close state).

## Consequences

- Cross-thread send/close is safe without exposing the loop to users. - Lock scope is tiny and callback-free, which rules out lock-inversion deadlocks; verified with loom in M1. - The generation id prevents acting on a recycled fd/slot.
