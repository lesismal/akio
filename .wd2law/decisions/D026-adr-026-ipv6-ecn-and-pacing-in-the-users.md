---
id: D026
title: 'ADR-026: IPv6, ECN and pacing in the userspace TCP/IP stack'
status: accepted
owner: lesismal
refs:
    - docs/adr/026-userspace-ipv6-ecn-pacing.md
created_at: "2026-11-17T23:54:21+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

akio-dpdk's own stack (crates/akio-dpdk/src/net) was IPv4-only: a listener on an IPv6 address was refused, dial to one failed with Unsupported. DEV-PLAN listed "IPv6/NDP, offloads, pacing/ECN" as not done. DpdkConfig is #[non_exhaustive] and the crate is experimental (outside the semver promise), but its API is snapshotted, so new fields are recorded here.

## Decision

1. **IPv6 is on when the stack has an IPv6 address.** DpdkConfig gains address6: Option<Ipv6Addr> (default None: IPv4 only, nothing changes), prefix_len6: u8 (64) and gateway6: Option<Ipv6Addr>. With address6 set the stack also takes the link-local address derived from its MAC (modified EUI-64). Addresses are static: no SLAAC, router advertisements are ignored (the gateway is configured), as the IPv4 side has no DHCP. 2. **Listeners are dual-stack.** A listener's port serves IPv4 and IPv6 alike (ports are per device already). The listener address may be 0.0.0.0, the IPv4 address, ::, address6…

## Consequences

- Additive public API: five fields of DpdkConfig (snapshot api/akio-dpdk.txt). - The IPv4 path stays monomorphic: a connection keeps IPv4 endpoints inline (IPv6 boxed) and hands them to the output path by reference, which sends IPv4 without a family dispatch; the pseudo-header address sum is computed once per packet; pacing state and UDP peers are boxed so unpaced TCP connections stay main's size; ISNs and SYN cookies hash IPv4's four words as before. The connection-table key is 20 bytes for both families (IPv4 in its mapped form), hashed as two words, and the neighbour caches use the stack's…
