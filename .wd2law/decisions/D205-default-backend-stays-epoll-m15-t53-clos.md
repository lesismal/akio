---
id: D205
title: Default backend stays epoll; M15-T53 closed as n/a
status: accepted
owner: lesismal
refs:
    - M15-T53
    - ADR-224
    - ADR-220
created_at: "2026-12-08T04:20:01+08:00"
created_by: lesismal
updated_at: "2026-12-08T04:20:01+08:00"
updated_by: lesismal
---

## Context

M15-T53 asked to optimize the DEV-PLAN row 'Event loops defaulted to io_uring on Linux; reverted before release'. The row records a choice of default backend, not code: ADR-224 (2026-12-02) reverted ADR-220, so epoll is the default and io_uring runs only where chosen. The io_uring loop itself is optimized under M15-T52.

## Decision

Keep epoll as the default event-loop backend on Linux, io_uring only where chosen (AKIO_DEFAULT_BACKEND=uring or .backend(Backend::IoUring)), per ADR-224. The row has nothing to optimize: it becomes n/a / n/a, closing it as a benchmark todo. Made by the coordinating session on the user's behalf.

## Consequences

No change to behaviour or the 1.0.0 release. Revisit only if a later benchmark shows io_uring winning across the default workloads (including TLS and HTTP/2, which were at about 0.99x).
