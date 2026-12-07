---
created_at: "2026-12-08T00:37:22+08:00"
created_by: lesismal
actor: agent:claude-code
branch: main
commit: b7c033e8
note: WebDAV PUT bodies bounded in memory, QUIC out-of-order data copied into bounded runs, DPDK queues claimed; regression tests
sessions:
    - S20261207-212343
---

## S20261207-212343 [open] Security fixes: WebDAV PUT body limit, QUIC reassembly memory, DPDK shared queue
- by lesismal (agent:claude-code) [main], since 12-07 21:23, tasks M13-T21
- last: Three high-severity fixes done and tested: WebDAV in-memory PUT bound (64 MiB default), QUIC out-of-order runs copied/disjoint/bounded, DPDK queue claims; CHANGELOG + DEV-PLAN rows (both languages)
- next: Commit
- next: workspace suite on macOS/Linux epoll/io_uring before push
- next: then wd2law done

Next todo: M13-T16 Move cold paths out of the HTTP/1 hot path
