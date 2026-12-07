---
id: D012
title: 'ADR-012: SOCKS5 BIND / UDP ASSOCIATE, Engine::adopt_tcp, and akio-log filters'
status: accepted
owner: lesismal
refs:
    - docs/adr/012-socks-commands-and-log-filters.md
created_at: "2026-11-16T23:43:40+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

Two items were left open in docs/DEV-PLAN.md:

## Decision

1. **Engine::adopt_tcp(stream, acceptor, on_error)** (in akio): serves an already connected std::net::TcpStream like a dialed connection that has just connected, on the same I/O threads as dial. Backends implement a new hidden Group::adopt (default: Unsupported); the epoll and io_uring groups pass the stream through their existing dial path, which opens a connected stream immediately (writable at once, no pending error). No new reactor code. 2. **SOCKS5 BIND and UDP ASSOCIATE (RFC 1928), off by default.** Socks::bind(bool), Socks::bind_timeout(Duration) (60 s), Socks::udp_associate(bool),…

## Consequences

- Disabled-statement cost unchanged: on macOS the benchmark binary built against this change is byte-identical to the one built against the previous commit; on x86_64 (gpu51, quiet host, 5 alternating rounds, medians) a disabled trace! with 2 key-values is 0.400 → 0.401 ns, log_enabled! 0.402 → 0.401 ns, an enabled info! 4.250 → 4.251 ns. With max_level_info the disabled trace! is gone (0.199 ns, the benchmark loop alone). - Cargo features are unified across the dependency graph: a library that enabled a cap would cap every crate of the application, so the docs reserve them for applications.…
