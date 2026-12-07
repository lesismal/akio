---
id: D081
title: 'ADR-083: TURN dual allocations and ECN across the relay'
status: accepted
owner: lesismal
refs:
    - docs/adr/083-turn-dual-allocations-ecn-relay.md
    - ADR-076
    - ADR-077
    - ADR-082
    - ADR-091
created_at: "2026-11-22T18:15:38+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:26+08:00"
updated_by: lesismal
---

## Context

Two leftovers of akio-turn, both listed as not done elsewhere:

## Decision

### Server: dual allocations

## Consequences

- Behaviour change: on a server with additional_relay_ip, REQUESTED-ADDRESS-FAMILY of the other family now succeeds instead of 440. With an IPv6 relay_ip and an IPv4 additional_relay_ip, an Allocate without the attribute now gets IPv4 (RFC 8656). Without additional_relay_ip, nothing changes except that a dual request is answered with ADDRESS-ERROR-CODE (before, the attribute was ignored). - ECN validation (ADR-077 / ADR-082) now succeeds through akio-turn over UDP and DTLS. - Public API: additions only (api/akio-turn.txt, api/akio-webrtc.txt). - Performance: UDP relay A/B against main on…
