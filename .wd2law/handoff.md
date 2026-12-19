---
created_at: "2026-12-19T15:31:48+08:00"
created_by: lesismal
actor: agent:dsh
branch: main
commit: 7f046fb6d
sessions:
    - S20261208-031329
    - S20261210-011256
---

## S20261208-031329 [paused] Get an external security review of akio-crypto, akio-tls, the HTTP/1 and HTTP/2 parsers
- by lesismal (agent:claude-code) [main], since 12-08 03:13, tasks M14-T01
- last: waiting: user engages an external reviewer (docs/security-review/engagement.md)
- next: user engages a reviewer per docs/security-review/engagement.md
- next: file report and close findings

## S20261210-011256 [open] lead TM1: Benchmark and optimization backlog
- by lesismal (agent:dsh) [main], since 12-10 01:12, tasks 
- last: TM1: M15-T19 eBPF tuning merged (04ccf9e362; hash steering 123.02→102.87 ns/call, -16.4%) and new M15-T56 KCP bulk-with-FEC merged (e290fb21c2; aes+FEC 1164→2372 Mbit/s, 2.038× main and 1.455× kcp-go, RcvbufErrors 16008→0, retrans 212130→0; plain/echo level). Full cargo test merge gates passed; 45/48 M15 tasks merged. The stale open-todos entries for crypto primitives and io_uring ring sends were already done (ADR-222/106), so the new task targets the real remaining KCP FEC gap instead.
- next: T05 needs a multi-node NUMA host (dual-socket, or a 5995WX board with working NPS2/NPS4)
- next: T07 needs an aarch64 host
- next: T20 needs a real-NIC DPDK host. Resume the team when hardware is available.

team TM1 · Benchmark and optimization backlog · 3 members · impl 3 · done 45
Next todo: M15-T07 Benchmark: Crypto on aarch64
