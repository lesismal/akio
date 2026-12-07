---
created_at: "2026-12-08T04:38:53+08:00"
created_by: lesismal
actor: agent:claude-code
branch: main
commit: 95b640df
note: 'In-batch timer check measured: costs nothing (plaintext 0.999, 512 pending timers 1.000, CPU/request equal); without it async on epoll swings 0.95-1.19 of main, so it stays. Commit 95b640df; DEV-PLAN row yes/yes.'
sessions:
    - S20261208-031329
    - S20261208-035257
    - S20261208-040052
---

## S20261208-031329 [paused] Get an external security review of akio-crypto, akio-tls, the HTTP/1 and HTTP/2 parsers
- by lesismal (agent:claude-code) [main], since 12-08 03:13, tasks M14-T01
- last: Review package and SECURITY.md committed (218f978e); task stays open until the external report is filed
- next: user engages a reviewer per docs/security-review/engagement.md
- next: file report and close findings

## S20261208-035257 [open] Optimize: Event loops fire due timers every 64 events within a poll batch
- by lesismal (agent:claude-code) [main], since 12-08 03:52, tasks M15-T51

## S20261208-040052 [open] Optimize: The io_uring event loop fires due timers every 64 completions and submits what…
- by lesismal (agent:claude-code) [main], since 12-08 04:00, tasks M15-T52
- last: Measured: in-batch timer check costs nothing (plaintext 0.999, pending timers 1.000); no-check build swings 0.95-1.19 on async; kept. Commit 95b640df pushed.
- next: none

Next todo: M15-T03 Benchmark: UDP accept filter: per-peer and datagram listeners, bound sockets, QUIC Initials
