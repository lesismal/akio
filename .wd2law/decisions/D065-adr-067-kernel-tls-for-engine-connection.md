---
id: D065
title: 'ADR-067: Kernel TLS for engine connections, hardware-first'
status: accepted
owner: lesismal
refs:
    - docs/adr/067-kernel-tls-engine-offload.md
created_at: "2026-11-21T06:49:35+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:25+08:00"
updated_by: lesismal
---

## Context

The kTLS evaluation of 2026-11-16 (docs/BENCHMARKS.md, "Kernel TLS (kTLS) evaluation") found Linux 7.0's software kTLS slower than akio-tls's own record layer in every case measured (0.40x to 0.83x), so the offload stayed behind the experimental experimental-ktls feature: a blocking test stream, a benchmark and an interop mode, not wired into Tls or the engine.

## Decision

### 1. Policy: akio_tls::Ktls

## Consequences

- The default build and Off are unchanged in behaviour and, measured, in speed (docs/BENCHMARKS.md, "Kernel TLS in the engine"). - On a NIC with TLS offload, Hardware removes the record crypto from the CPU and makes sendfile zero-copy for TLS connections, without risking a slowdown on other hosts. - Transport implementors outside the workspace are unaffected (default methods).
