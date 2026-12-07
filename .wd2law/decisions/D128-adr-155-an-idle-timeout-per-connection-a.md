---
id: D128
title: 'ADR-155: An idle timeout per connection, and UDP listeners removed and drained'
status: accepted
owner: lesismal
refs:
    - docs/adr/155-per-connection-idle-and-udp-listener-removal.md
    - ADR-065
    - ADR-099
    - ADR-130
created_at: "2026-11-26T01:37:06+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:28+08:00"
updated_by: lesismal
---

## Context

**Idle timeouts.** The engine has two idle timeouts, each for every connection it serves: Config::idle_timeout (TCP, counting received data only) and Config::udp_idle_timeout (UDP peers, the HTTP/3 listeners' too). A gateway's layer 4 services (akit's, after fit's) each have an idle timeout of their own (10 minutes for TCP and 1 for UDP by default), and a relay between a client connection and an upstream one is idle only when neither side sends: a download is a client connection that only receives writes. akit sweeps its connections on a timer thread of its own and raises the engine's UDP…

## Decision

1. **Conn::set_idle_timeout(Option<Duration>)** gives one connection an idle timeout in place of the engine's: a TCP connection (accepted or dialed) or a UDP peer (of a listener or a bound socket, or dial_udp's). Some(d) closes it after d without activity (at least 1 ms), None never. **Conn::set_idle_counts_writes(bool)** counts data the connection sends as activity too, for its own timeout or the engine's. Both can be called from any thread at any time; the close happens on the connection's I/O thread exactly as the engine's idle close does (on_close with ErrorKind::TimedOut "idle timeout",…

## Consequences

- akit sets each relayed connection's and UDP session's idle timeout from its service (with writes counted on both sides of a relay) and lets akio close it; its timer sweep and the raised engine UDP idle timeout go. A reload removes, changes and drains HTTP/3 listeners as it does TCP ones. - IdleRule makes each loop's per-connection record 16 bytes larger. - While a removed UDP listener drains next to a new one on the same address, the kernel still hashes part of the new peers onto the old sockets, which drop them until the drain ends: a short drain (or another port) keeps that gap small.…
