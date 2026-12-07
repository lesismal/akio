---
id: D089
title: 'ADR-093: The interface a UDP datagram arrived on, opt-in per bound socket; mDNS places queries by it'
status: accepted
owner: lesismal
refs:
    - docs/adr/093-udp-arrival-interface.md
    - ADR-065
    - ADR-078
created_at: "2026-11-23T19:30:14+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:26+08:00"
updated_by: lesismal
---

## Context

ADR-078 update 4 left one item open: the engine does not tell a handler which interface a datagram arrived on. akio-webrtc's mDNS responder answers each record only on the link of its address (RFC 6762 §6.2), so it must know the link a query came from. Without the arrival interface it infers it from the source address (Mdns::link_of_src): the source's scope id (IPv6 link-local), else the interface that holds the address, else the one whose subnet holds it (the longest prefix). That inference is wrong, or impossible, when:

## Decision

1. **Public API (akio-core), additive.** - UdpBinding::set_recv_interface(&self, on: bool) -> io::Result<()>: asks the kernel to report (or stop reporting) the arrival interface of every datagram the socket receives. Linux: IP_PKTINFO and IPV6_RECVPKTINFO; macOS: IP_RECVPKTINFO and IPV6_RECVPKTINFO. An IPv6 socket sets both (a dual-stack socket receives IPv4 datagrams as mapped addresses, reported through the IPv4 option); it succeeds when either option is accepted. Elsewhere it fails with ErrorKind::Unsupported. Datagrams already queued when it is called arrive without the interface. -…

## Consequences

- New public API: UdpBinding::set_recv_interface, Conn::rx_interface (akio-core, re-exported by akio); akio_sys::{enable_recv_interface, RecvInfo}, RecvBatch::info / RecvBatch::interface (Linux), recv_from_info (macOS). Nothing existing changes signature. - Sockets that do not opt in: same system calls, same control messages; each receive slot's control buffer is 32 (Linux) or 64 (macOS) bytes larger; the A/B below measures no regression. - mDNS answers a query from a link that shares its prefix with another interface on the right link, and a query from a source on no subnet of ours by…
