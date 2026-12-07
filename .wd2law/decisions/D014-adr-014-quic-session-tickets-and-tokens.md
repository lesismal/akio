---
id: D014
title: 'ADR-014: QUIC session tickets and tokens bound to the QUIC version'
status: accepted
owner: lesismal
refs:
    - docs/adr/014-quic-version-bound-resumption.md
    - ADR-013
created_at: "2026-11-17T00:51:29+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

RFC 9369 section 5 makes TLS session tickets and NEW_TOKEN tokens specific to the QUIC version of the connection that provided them:

## Decision

1. **Tickets carry the QUIC version** (akio-tls). The session encoding gets a quic_version field (format 3; format 2 sessions decode as version 0, "unbound"). TLS over TCP uses 0. The hidden QUIC interface between akio-tls and akio-quic (akio_tls::quic, doc(hidden), not in the public API snapshots) gains: - QuicTls::client_versioned(.., version): offers only a ticket of version (other versions' tickets stay in the cache) and keeps new tickets under it; - QuicTls::server_versioned(.., version): resumes only a ticket of version (the client's first version); another one is skipped like an…

## Consequences

- A server rejects a ticket from the other version even from clients that ignore RFC 9369 section 5. ngtcp2 1.11's example client is one: it resumes a ticket from a connection moved to v2 by starting in v1 again. It now gets a full handshake without 0-RTT there; started in v2 (-v v2) it resumes with 0-RTT. tools/interop/quic/ngtcp2-cvn.sh checks all three cases (a v1 ticket across the switch, the v2 ticket in v1 rejected, in v2 accepted). - ClientConfig::version is the version a client starts in when it holds nothing for the server; with a ticket or token, the version they came from wins. A…
