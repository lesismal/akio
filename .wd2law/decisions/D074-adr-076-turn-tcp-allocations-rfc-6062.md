---
id: D074
title: 'ADR-076: TURN TCP allocations (RFC 6062)'
status: accepted
owner: lesismal
refs:
    - docs/adr/076-turn-tcp-allocations.md
    - ADR-032
    - ADR-083
created_at: "2026-11-22T00:26:23+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:26+08:00"
updated_by: lesismal
---

## Context

akio-turn served TURN over UDP, TCP, TLS and DTLS, but every relay was a UDP socket: an Allocate asking for REQUESTED-TRANSPORT TCP got 442, and the sans-io client could only ask for UDP. DEV-PLAN recorded "RFC 6062 TCP relays not implemented: WebRTC never uses them", and the book's WebRTC chapter listed TCP relays as not done.

## Decision

### Server

## Consequences

- akio-turn depends on akio-sys (in-house, already in the graph through akio) for the listener and the poller. No third-party dependency. - Behaviour change: an Allocate for TCP over UDP or DTLS is now 400 instead of 442 (RFC 6062 section 5.1); over TCP/TLS it now succeeds unless TurnConfig::tcp_relays is false. - New public API: TurnConfig::{tcp_relays, max_tcp_connections, tcp_relay_buffer} and TurnConfig::tcp_relays(); TurnEnv::{open_tcp_relay, close_tcp_relay, connect_peer, accept_peer, connection_bound, close_connection}; TurnCore::{tcp_connected, tcp_incoming, tcp_closed};…
