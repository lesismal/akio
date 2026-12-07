---
id: D005
title: 'ADR-005: Dependency policy'
status: accepted
owner: lesismal
refs:
    - docs/adr/005-dependency-policy.md
created_at: "2026-11-13T16:58:33+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:22+08:00"
updated_by: lesismal
---

## Decision

Core crates (akio-core, akio-buf, akio-timer, akio-pool) are close to dependency-free; libc is allowed for akio-sys. Mature **sans-io** crates are reused behind feature flags rather than rewritten: rustls (TLS), quinn-proto or quiche (QUIC, decided in M5 after evaluation), aya (eBPF), io-uring (or a thin in-house wrapper). No in-house cryptography. Protocol state machines we own (HTTP/1, HTTP/2, WebSocket, KCP) are sans-io and fuzzed.

## Consequences

- Security and schedule win over fib's zero-dependency stance. - Each added dependency needs an ADR note and passes cargo-deny/cargo-audit in CI (added by 1.0). - unsafe is confined to akio-sys, the backends and akio-buf; all other crates #![forbid(unsafe_code)].
