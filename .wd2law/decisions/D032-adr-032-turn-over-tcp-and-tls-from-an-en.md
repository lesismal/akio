---
id: D032
title: 'ADR-032: TURN over TCP and TLS from an Endpoint, active and server ICE-TCP, simulcast with Chrome'
status: accepted
owner: lesismal
refs:
    - docs/adr/032-webrtc-turn-streams-ice-tcp-simulcast.md
    - ADR-017
created_at: "2026-11-18T13:18:15+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:24+08:00"
updated_by: lesismal
---

## Context

[ADR-017](017-webrtc-turn-gaps.md) left these WebRTC gaps open:

## Decision

### 1. Relayed candidates over TCP and TLS (akio-webrtc)

## Consequences

- Public API (additive): RelayServer (udp, tcp, tls, from_url, tls_config, addr, transport), Endpoint::{gather_relay_via, dial_tcp, candidate_filter}, RtcServer::{tcp_candidates, tcp}, RtcTcp (an Acceptor) and its hidden handler IceTcp, Peer::request_layer_keyframe, Candidate::{kind, transport}; akio-ice (internal tier): Candidate::relayed_over_stream. Snapshots refreshed. gather_relay now also re-allocates a lost allocation (it used to stay dead). - The UDP datapath is unchanged for endpoints and servers without TCP or relays: the TCP side and the relay list are only looked at when they…
