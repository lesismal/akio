---
created_at: "2026-12-08T04:20:22+08:00"
created_by: lesismal
actor: agent:claude-code
branch: main
commit: a9385326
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
- last: Candidate: uncorked sends on io_uring loops' own thread (timer answers) left to ring sends via LoopLink::batches_own_sends; unit test added; build+A/B queued on host /root/m15t52
- next: read /root/m15t52/ab results
- next: land or drop

Next todo: M15-T03 Benchmark: UDP accept filter: per-peer and datagram listeners, bound sockets, QUIC Initials
