---
id: D180
title: 'ADR-220: Event loops default to io_uring on Linux'
status: superseded
owner: lesismal
refs:
    - docs/adr/220-event-loops-default-to-io-uring.md
    - ADR-004
    - ADR-029
    - ADR-104
    - ADR-130
    - ADR-216
    - ADR-217
    - ADR-224
    - superseded-by:D184
created_at: "2026-12-02T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:42+08:00"
updated_by: lesismal
---

## Context

A TCP or Unix-domain listener that does not choose its backend has run on epoll (kqueue on macOS) since ADR-004. io_uring has been available with .backend(Backend::IoUring(..)) and the diagnostic knob AKIO_DEFAULT_BACKEND=uring (ADR-029). Work stealing, the default scheduling since ADR-104, runs on epoll only, so this concerns listeners with event loops: those that call .scheduling(Scheduling::EventLoops), or all listeners under AKIO_DEFAULT_SCHEDULING=event-loops.

## Decision

1. **On Linux, a TCP or Unix-domain listener with event loops that does not choose a backend runs on io_uring** (UringConfig::default(), non-strict). This includes accepted and inherited sockets, and listeners that share a group (ADR-130). It does not apply to: - listeners that call .backend(..); - work stealing; - BPF steering (Accel::Ebpf); - UDP and datagram listeners; - client-only threads (dial); - macOS. 2. **It falls back to epoll by itself.** The backend's probe (Linux 5.19+, io_uring_setup allowed, the opcodes and a provided-buffer ring) now runs once per process. The fallback is…

## Consequences

- Applications on event loops get the io_uring numbers above without code changes. Applications whose profile is TLS-heavy, or that prefer epoll for other reasons (tooling, strace-style debugging, kernels with io_uring bugs), set .backend(Backend::Epoll) per listener or AKIO_DEFAULT_BACKEND=epoll for the process. - Behaviour that differs by backend now differs by default for event loops. Two examples: when queued bytes leave the count (a ring send counts until its completion is reaped: see the WsSender::queued_bytes note), and the provided-buffer ring's memory per thread. The workspace suite…
