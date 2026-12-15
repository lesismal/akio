---
created_at: "2026-12-16T03:04:43+08:00"
created_by: lesismal
actor: agent:dsh
branch: main
commit: a8759b52
note: 'TM1: T23 SCTP, M14-T03 flake, T24 WebRTC, T25 media server merged (16/47); T26 BitTorrent measured, rebasing'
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
- last: T25 review round 1 bounced on 'delivered bytes identical' claim (RTSP/HLS differ); impl-a fixed docs 6e494175 (per-byte ratios 0.633/0.629/0.477, range 0.24-0.63), now review round 2. T26 measured (akio 2.64x same-client, 1.31x sender, 2.19x leecher vs libtorrent); impl-b finish verify. gpu51 has external qwen4/ha-compare load; T26 discarded 2 windows.
- next: run Window 2 (M15-T17) -> review/merge -> Window 3 (M15-T18) -> review/merge once gpu51 is quiet

team TM1 · Benchmark and optimization backlog · 3 members · impl 31 · done 16
Next todo: M15-T07 Benchmark: Crypto on aarch64
