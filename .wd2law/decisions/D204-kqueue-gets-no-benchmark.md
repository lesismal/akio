---
id: D204
title: kqueue gets no benchmark
status: accepted
owner: lesismal
refs:
    - M15-T02
    - docs/rules.md
created_at: "2026-12-08T03:48:47+08:00"
created_by: lesismal
updated_at: "2026-12-08T03:48:47+08:00"
updated_by: lesismal
---

## Context

M15-T02 asked whether the kqueue event loop (akio-epoll on macOS) gets a benchmark. kqueue is akio's development and debug backend; rule 17 accepts load-test numbers only from Linux on the benchmark host and discards macOS numbers, and load tests never run on the developers' Macs. No idle macOS host exists.

## Decision

kqueue is not benchmarked or optimized for throughput. It shares the reactor logic with epoll (akio-epoll), whose performance is measured and optimized on Linux; kqueue stays covered by the test suite on macOS (every backend's tests, the whole-suite run before a push). Its DEV-PLAN section 4 row is n/a / n/a, which closes it as a benchmark todo.

## Consequences

No macOS performance claims are made; macOS is for development. If akio is ever recommended for production on macOS or FreeBSD, this is reopened with a quiet host of that OS and its own baseline.
