---
id: D006
title: 'ADR-006: Role of eBPF'
status: accepted
owner: lesismal
refs:
    - docs/adr/006-ebpf-role.md
created_at: "2026-11-13T16:58:33+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:22+08:00"
updated_by: lesismal
---

## Decision

eBPF is an **acceleration/steering layer**, orthogonal to the I/O backend: Listener::accel(Accel::Ebpf) combined with any Backend. Planned uses: (1) SO_REUSEPORT BPF program choosing the I/O thread (CPU affinity / consistent hash), (2) sockmap / sk_msg in-kernel forwarding for proxy and relay paths, (3) optional XDP filtering / rate limiting. AF_XDP is an optional lighter kernel-bypass data path next to DPDK. Without privileges or kernel support, akio degrades to default SO_REUSEPORT hashing. Implemented with aya in M5.

## Consequences

- eBPF stays optional and never blocks a deployment. - No pretence that eBPF itself performs userspace I/O.
