---
id: D086
title: 'ADR-088: NUMA placement of the engine''s threads, off by default'
status: accepted
owner: lesismal
refs:
    - docs/adr/088-numa-placement.md
    - ADR-104
    - ADR-129
created_at: "2026-11-23T01:53:49+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:26+08:00"
updated_by: lesismal
---

## Context

On a machine with several NUMA nodes (two-socket servers, EPYC in NPS2/NPS4 mode), memory and PCIe devices belong to one node each; a thread on another node reaches them over the interconnect, at about 1.5–2x the latency. The engine already keeps most state per I/O thread: a connection lives on one thread for its whole life, buffers come from per-thread pools that the thread itself first touches, timers are per thread. What it did not do was keep a thread on one node: the scheduler could move it, and nothing put it near the network interface. Thread pinning existed only with eBPF CPU steering…

## Decision

1. **akio-sys numa**: nodes() reads /sys/devices/system/node/node<N>/cpulist (a kernel without NUMA reads as one node with the online CPUs), interface_node(name) reads /sys/class/net/<name>/device/numa_node (None for -1), parse_cpulist, set_incoming_cpu / incoming_cpu (SO_INCOMING_CPU). Linux only; Unsupported elsewhere. Interface names are checked (no /, no dot names, at most 15 bytes) before they become a path. 2. **akio numa module, EngineBuilder::numa(NumaConfig)**, off by default. NumaPlacement: Off, Spread (thread i of each group on node i % n), Nodes(ids) (only those nodes, round…

## Consequences

- Additive API: akio::{NumaConfig, NumaPlacement, NumaStatus, NumaReport, ThreadPlacement}, EngineBuilder::numa, Engine::numa_status, akio_sys::numa. PoolConfig::on_start and ThreadHook are #[doc(hidden)]. - With placement off (the default) the build path only reads AKIO_NUMA; the I/O path is the same. - incoming_cpu matches only when the CPU that processes a packet is one a socket names: with loopback traffic that is the client's CPU, so on one host it changes nothing; it needs the interface's interrupts (RSS / RPS) on the server's CPUs.
