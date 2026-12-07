---
id: D129
title: 'ADR-156: Spliced tunnels and a connection''s TCP counters'
status: accepted
owner: lesismal
refs:
    - docs/adr/156-spliced-tunnels-and-tcp-counters.md
    - ADR-027
created_at: "2026-11-26T01:37:41+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:28+08:00"
updated_by: lesismal
---

## Context

ADR-027 gave akio-socks a kernel fast path for CONNECT tunnels: the sockmap Relay, a splice whose callback writes the SOCKS reply ahead of the relayed bytes (splice_inner_with), and byte_counts(&TcpStream), from which socks keeps its idle timeout and closes a side only once the other's data reached it (SpliceCtl, private, with its own drain thread).

## Decision

1. **A connection's counters.** conn_byte_counts(&Conn<H>) and inner_byte_counts(&ConnInner) in akio-ebpf (the counters are Linux socket options, akio-ebpf already reads them). ByteCounts (#[non_exhaustive]) gains unread (SIOCINQ) and consumed() (received - unread): what userspace read, whatever layer read it, so a proxy needs no count of its own. TCP_INFO, SIOCINQ and SIOCOUTQ are three calls; they are read again (up to eight times) until TCP_INFO is the same before and after the two ioctls. The kernel counts a FIN as a byte: received leaves the peer's out while tcpi_state says it arrived…

## Consequences

- akit drops Conn::inner and its copy of the drain: Relay::tunnel replaces sockmap::splice, Tunnel::moved its probe and close_after_forward its Drain, and connections of listeners with proxy_protocol can be spliced (the base counts the header). - The counters and the tunnel are Linux-only like the relay: elsewhere they report Unsupported, and a tunnel cannot be made. - The drain thread polls at 1 ms while drains wait; it sleeps on a condition variable otherwise.
