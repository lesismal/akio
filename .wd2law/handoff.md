---
created_at: "2026-12-08T04:39:07+08:00"
created_by: lesismal
actor: agent:claude-code
branch: main
commit: c916756b
note: 'M15-T51 closed: in-batch timer check costs nothing measurable, kept'
sessions:
    - S20261208-031329
    - S20261208-040052
---

## S20261208-031329 [paused] Get an external security review of akio-crypto, akio-tls, the HTTP/1 and HTTP/2 parsers
- by lesismal (agent:claude-code) [main], since 12-08 03:13, tasks M14-T01
- last: Review package and SECURITY.md committed (218f978e); task stays open until the external report is filed
- next: user engages a reviewer per docs/security-review/engagement.md
- next: file report and close findings

## S20261208-040052 [open] Optimize: The io_uring event loop fires due timers every 64 completions and submits what…
- by lesismal (agent:claude-code) [main], since 12-08 04:00, tasks M15-T52
- last: Measured: in-batch timer check costs nothing (plaintext 0.999, pending timers 1.000); no-check build swings 0.95-1.19 on async; kept. Commit 95b640df pushed.
- next: none

Next todo: M15-T03 Benchmark: UDP accept filter: per-peer and datagram listeners, bound sockets, QUIC Initials
