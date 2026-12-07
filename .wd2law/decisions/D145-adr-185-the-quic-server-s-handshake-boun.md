---
id: D145
title: 'ADR-185: The QUIC server''s handshake bounds'
status: accepted
owner: lesismal
refs:
    - docs/adr/185-quic-handshake-bounds.md
    - ADR-184
created_at: "2026-11-27T07:55:21+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:29+08:00"
updated_by: lesismal
---

## Context

A QUIC handshake costs the server a connection's state, a TLS handshake (a signature) and up to three times the bytes it received, for one Initial that costs its sender nothing and may come from a forged address. fit's tunnel hub bounds what handshakes may hold: handshake_timeout (10 s) drops a connection whose handshake is not done in time, and max_handshakes (64) bounds those in progress: past half of them a client proves its address with a Retry first, so Initials from forged addresses hold at most half, and past all of them a new client's Initial is dropped (it sends it again and gets in…

## Decision

1. **ServerConfig::max_handshakes(n)** (default DEFAULT_MAX_HANDSHAKES, 8192; usize::MAX lifts it; 0 is taken as 1). The endpoint already counts handshakes in progress (from a new connection to its HandshakeDone or Drained event, shared by a server's clones). For a new client's Initial, after the accept filter and max_connections: at n it is dropped, nothing kept and nothing sent, and counted in QuicServer::refused_connections(); from n / 2 on, one without a valid token (a Retry's, or NEW_TOKEN's) gets a Retry, as before from 4096. The default keeps the old threshold (half of 8192) and adds…

## Consequences

- akit's hub maps its QUIC listener's handshake_timeout and max_handshakes onto these, with fit's defaults (10 s, 64) in its own configuration; the time a connection may go without its link's stream after the handshake stays akit's (a timer of its own, as fit's streamWait). - Behaviour change: a server's handshakes now end after 10 s by default (before, only the idle timeout of 30 s, renewed by every client packet, ended them); and past 8192 in progress new clients wait instead of all being taken. - Cost: one comparison per new client Initial, one more deadline in a server connection's timer…
