---
id: D146
title: 'ADR-186: akio-turn for an embedding server'
status: accepted
owner: lesismal
refs:
    - docs/adr/186-turn-embedding-server.md
    - ADR-076
    - ADR-184
created_at: "2026-11-27T10:48:44+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:29+08:00"
updated_by: lesismal
---

## Context

akit's TURN role (webrtc.turn) runs akio-turn's TurnServer with the settings fit's role gives pion/fib's TURN server. Three of them had nothing to land on: port_min..port_max, the range of ports relayed sockets are bound on (the range a firewall in front of the server opens; fit-examples' webrtc-turn sets 49152-49999); nonce_secret, the key nonces are made with, shared by servers behind one load balancer so that each takes the others' nonces; and max_stream_message, the largest message a TCP or TLS client may send, which bounds what its connection holds of a message not yet whole (fit: 8 KiB…

## Decision

1. **TurnConfig::relay_ports: Option<(u16, u16)>** (relay_ports(min, max), in either order, port 0 never one; None, the default, leaves each port to the kernel). TurnServer binds a relay with port 0 by trying the range from a random port of it on, as fib does, so that a port just freed (which a peer may still be sending to) is not handed out again at once: a port one of its own relays holds is skipped without a system call (the relay table), one another socket holds is skipped when the bind fails with AddrInUse (UDP relays are bound without SO_REUSEPORT, so the kernel says so). Any other…

## Consequences

- akit binds relays in the member's range and drops its refusal and its two warnings. - With a range, an Allocate costs a bind per port held by something else, up to the range's size when it is used up; ports held by the server's own relays cost a hash lookup. - A nonce of an older server, whose expiry counted from its start, reads as long expired: clients holding one get a 438 and a fresh nonce once, as after any restart.
