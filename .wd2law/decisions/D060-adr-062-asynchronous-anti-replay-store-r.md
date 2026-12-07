---
id: D060
title: 'ADR-062: Asynchronous anti-replay store, rotating ticket keys, status_request_v2 and BoGo for akio-tls'
status: accepted
owner: lesismal
refs:
    - docs/adr/062-tls-async-anti-replay-ticket-rotation-bogo.md
    - ADR-013
    - ADR-038
    - ADR-049
created_at: "2026-11-20T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:25+08:00"
updated_by: lesismal
---

## Context

The TLS items still open in the development plan:

## Decision

### OCSP (item 1)

## Consequences

- Public API (additive): akio-core Transport::set_waker (provided method), TransportWaker; akio-tls AsyncAntiReplayStore, ReplayCheck, ServerConfigBuilder::async_anti_replay_store, ServerConfigBuilder::anti_replay_timeout, TicketKeys, MAX_TICKET_KEYS, ServerConfigBuilder::session_ticket_keys. Hidden (outside the promise): QuicTls::set_waker, QuicTls::suspended, QuicTls::resume, Connection::suspended, Connection::wait_resumable. - A suspended handshake holds its ClientHello and what arrived after it (bounded) until the answer or the timeout; a store that never answers costs each 0-RTT…
