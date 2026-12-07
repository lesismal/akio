---
id: D027
title: 'ADR-027: XDP rate limiting, thread pinning, the eBPF hash tier and spliced SOCKS tunnels'
status: accepted
owner: lesismal
refs:
    - docs/adr/027-ebpf-xdp-pinning-socks-splice.md
    - ADR-006
    - ADR-009
created_at: "2026-11-18T03:38:47+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

ADR-006 planned three eBPF uses. M5 shipped SO_REUSEPORT steering and the sockmap relay but left five gaps: XDP rate limiting, I/O-thread CPU pinning (without it Steering::Cpu picks thread cpu % n, but nothing keeps that thread on that CPU), wiring the relay into akio-socks, an eBPF tier for hash steering, and a benchmark. Two more problems came up while closing them:

## Decision

1. **akio_ebpf::xdp** (new module): RateLimiter::attach(interface, &XdpLimit) / attach_index, mode(), attachment(), stats() -> XdpStats { passed, dropped, new_sources }, forget(IpAddr), detach(); dropping it detaches. XdpLimit { rate, burst, max_sources, count: Count::{TcpSyn, AllPackets}, mode: XdpMode::{Auto, Native, Generic} } (#[non_exhaustive], defaults per ADR-009: 100 packets/s, burst 200, 16384 sources, SYN only, auto mode). Attachment::{Link, Netlink}. - The program is hand-assembled like the others. Each source (IPv4 mapped to IPv6) has a token bucket kept as nanoseconds of credit…

## Consequences

- Everything stays optional and degrades: unprivileged or old kernels get classic BPF, no XDP, and userspace relaying. - The XDP limit is per source *and per receiving CPU*. Spoofed-source floods are not stopped (SYN cookies remain the answer to those), and VLAN-tagged frames are not counted. - Spliced bytes bypass the engine's write watermarks. The relay still requires Linux 6.15+ by default (ADR-006 note). - New unsafe lives only in akio-sys (sched_getaffinity/sched_setaffinity) and akio-ebpf sys (BPF_LINK_CREATE, map lookup, netlink socket I/O, TCP_INFO, SIOCOUTQ, SO_RCVLOWAT). Every block…
