---
id: D054
title: 'ADR-054: TURN over DTLS, mDNS over IPv6 and SDES-SRTP'
status: accepted
owner: lesismal
refs:
    - docs/adr/054-turn-dtls-mdns-ipv6-sdes.md
    - ADR-032
    - ADR-040
    - ADR-044
    - ADR-078
created_at: "2026-11-20T11:49:25+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:25+08:00"
updated_by: lesismal
---

## Context

crates/akio-webrtc/README.md listed three gaps that keep coming up with non-browser deployments:

## Decision

### 1. TURN over DTLS

## Consequences

- akio-turn depends on akio-dtls and akio-x509 (both already in the graph through akio / akio-tls); akio-webrtc moves akio-x509 from dev- to normal dependencies. - New public API: TurnServer::dtls, TurnServer::dtls_relay_of, TurnDtls (and the hidden TurnDtlsClient handler), RelayServer::dtls, RelayServer::transport() == "dtls", RtcConfig::enable_sdes_srtp, Engine::bind_udp_multicast_on. turns:...?transport=udp is no longer an error. - An SDES session's keys are only as secret as the signalling channel; the docs say so, and it is off by default. - IPv6 mDNS costs one more socket per resolving…
