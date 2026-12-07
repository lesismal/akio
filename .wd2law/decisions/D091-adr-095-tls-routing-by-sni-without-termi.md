---
id: D091
title: 'ADR-095: TLS routing by SNI without terminating it, and the PROXY protocol (akio-mux)'
status: accepted
owner: lesismal
refs:
    - docs/adr/095-mux-sni-routing-proxy-protocol.md
    - ADR-009
    - ADR-094
    - ADR-118
created_at: "2026-11-23T18:40:57+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:26+08:00"
updated_by: lesismal
---

## Context

akit (the gateway built on akio, the counterpart of fit) asked for two listener-side features (akit/docs/akio-api-requests.md, A4 and A5):

## Decision

### 1. Both live in akio-mux

## Consequences

- akit gets passthrough by name (Rule::TlsSni / Rule::TlsHello to a relay acceptor) and the client address behind load balancers, without akio-mux depending on akio-tls. - Tests cover hellos split across reads and across records, no SNI, malformed and oversized hellos, the sniff timeout, wildcard matching; PROXY v1/v2 valid, truncated, forged lengths, LOCAL, slowloris headers, untrusted peers; PROXY then an SNI rule on one connection. Fuzz targets mux_tls_hello and proxy_header check no panics, prefix consistency, and that encoding a parsed header parses back to it. - akio-http still reports…
