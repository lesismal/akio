---
id: D035
title: 'ADR-035: ECN on macOS and over the userspace stack''s UDP'
status: accepted
owner: lesismal
refs:
    - docs/adr/035-ecn-macos-and-userspace-udp.md
    - ADR-013
    - ADR-014
created_at: "2026-11-18T22:12:52+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:24+08:00"
updated_by: lesismal
---

## Context

akio-quic implements ECN (RFC 9000 section 13.4, RFC 9002 section 7.1): ECT(0) on sent packets, ACK_ECN counts, a ten-packet testing period, validation of the peer's counts with fallback, CE marks as congestion events. Compatible version negotiation (RFC 9368, v1 to v2 within one handshake, ADR-013 and ADR-014) is also done. The crate's README still listed both as gaps; what was really missing is the codepoint plumbing below QUIC outside Linux:

## Decision

1. **akio-sys, macOS** (new udp_mac module): enable_ecn (IP_RECVTOS and IPV6_RECVTCLASS), ecn_available (AKIO_UDP_ECN=0 turns it off, as on Linux), recv_from_ecn (one recvmsg, the codepoint from an IP_RECVTOS / IP_TOS byte or an IPV6_TCLASS int) and send_to_ecn (one sendmsg with an IP_TOS / IPV6_TCLASS int control message; an IPv6 socket reaches an IPv4 peer at its IPv4-mapped address). The same names as the Linux functions where they mean the same. The control data is built and parsed as plain bytes, bounded by msg_controllen: only recvmsg, sendmsg, setsockopt and two zeroed…

## Consequences

- Public API: macOS-only additions to akio-sys (not in the Linux API snapshots); the rest is hidden (akio-core's ConnInner) or crate-private (akio-dpdk's Iface). No snapshot change. - macOS QUIC connections validate ECN on loopback and on paths that carry it, against akio-quic and quic-go (tools/interop/quic/run.sh now checks ECN on macOS too); on a path that bleaches or drops marks the existing fallback applies (one PTO at worst). - A marked datagram on macOS is one sendmsg with a 16-byte control message, an unmarked one a sendto as before: no batching (macOS has no sendmmsg), no allocation.…
