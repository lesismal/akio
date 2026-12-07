---
id: D066
title: 'ADR-068: IPv6 autoconfiguration, Accurate ECN and AF_XDP shared UMEM / multi-buffer in the userspace stack'
status: accepted
owner: lesismal
refs:
    - docs/adr/068-userspace-stack-slaac-accecn-af-xdp-multibuffer.md
    - ADR-026
    - ADR-063
created_at: "2026-11-21T13:12:42+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:25+08:00"
updated_by: lesismal
---

## Context

akio-dpdk's own TCP/IP stack (akio-dpdk/src/net) left three groups of gaps after ADR-026 (IPv6) and ADR-063 (AF_XDP):

## Decision

### 1. SLAAC, router advertisements and DAD (opt-in)

## Consequences

- Hosts on an IPv6 network with routers need no static IPv6 configuration, and an address conflict is detected instead of silently breaking two hosts. - With AccECN, a peer learns how much congestion there was, not only that there was some; this stack still reacts as RFC 3168 does. - Jumbo frames work over AF_XDP; queues can share one pinned memory area.
