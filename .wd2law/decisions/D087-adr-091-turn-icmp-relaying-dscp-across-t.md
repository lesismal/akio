---
id: D087
title: 'ADR-091: TURN ICMP relaying, DSCP across the relay, and giving back one family'
status: accepted
owner: lesismal
refs:
    - docs/adr/091-turn-icmp-dscp-family-release.md
    - ADR-077
    - ADR-083
created_at: "2026-11-23T12:35:17+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:26+08:00"
updated_by: lesismal
---

## Context

ADR-083 (dual allocations, ECN across the relay) left four items not done:

## Decision

### akio and akio-sys: the traffic class byte, ICMP errors of bound sockets

## Consequences

- Behaviour change: akio-turn's relayed datagrams now keep the DSCP the sender set (before, the socket's, normally 0). copy_dscp(false) restores DSCP 0. On a network that bleaches DSCP nothing changes. - Behaviour change: akio-turn's UDP relay sockets have IP_RECVERR on Linux, and clients get ICMP Data indications for unreachable peers. Older akio_turn clients ignore them (no DATA); relay_icmp(false) turns it off. - UdpBinding::send_to on a bind_udp_icmp socket may make two sendmsg calls after an ICMP error; other sockets never do. - Public API: additions only (api/akio.txt,…
