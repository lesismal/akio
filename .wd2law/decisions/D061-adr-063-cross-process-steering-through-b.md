---
id: D061
title: 'ADR-063: Cross-process steering through bpffs, listener migration on reload, and AF_XDP'
status: accepted
owner: lesismal
refs:
    - docs/adr/063-shared-steering-migration-af-xdp.md
    - ADR-006
    - ADR-027
    - ADR-129
created_at: "2026-11-21T00:08:47+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:25+08:00"
updated_by: lesismal
---

## Context

ADR-006 and ADR-027 left four gaps in the eBPF and prefork work:

## Decision

### 1. Shared steering pinned in bpffs (akio_ebpf::SharedSteering)

## Consequences

- Everything stays optional and degrades to the previous behaviour. - A prefork ReusePort deployment with bpf_steering on Linux 5.14+ reloads without resetting connections, and with a policy that spans every worker. The price is privileges for the supervisor and the workers, and pins in bpffs while the supervisor runs. - Engine::set_threads stays Unsupported for listeners with steering, shared steering included: each worker's slot range is fixed by BpfSteering::threads. - New unsafe code is confined to akio-ebpf: sys (OBJ_PIN, OBJ_GET, OBJ_GET_INFO_BY_FD, a lookup of [u32; N] values) and the…
