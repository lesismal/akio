---
id: D184
title: 'ADR-224: epoll is the default backend; io_uring only where it is chosen'
status: accepted
owner: lesismal
refs:
    - docs/adr/224-epoll-is-the-default.md
    - ADR-029
    - ADR-217
    - ADR-220
created_at: "2026-12-02T03:58:53+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:31+08:00"
updated_by: lesismal
---

## Context

ADR-220 (2026-12-01, not released) made listeners with event loops on Linux run on io_uring when they did not choose a backend, falling back to epoll by themselves. The maintainer decided against it: every listener runs on epoll by default (kqueue on macOS), and io_uring runs only where the application or the operator asks for it.

## Decision

1. **A listener that does not choose a backend runs on epoll**, with work stealing or event loops, on Linux as on macOS (kqueue). This is the behaviour before ADR-220. 2. **io_uring runs only where it is chosen**: .backend(Backend::IoUring(..)) on the listener, or AKIO_DEFAULT_BACKEND=uring for the process (the test and diagnostic knob of ADR-029). An explicit choice keeps its behaviour: a warning and a fallback to epoll where the kernel lacks io_uring, or Unsupported with strict. 3. AKIO_DEFAULT_BACKEND=epoll stays accepted: it names the default explicitly (no warning about an unknown value).

## Consequences

- The code ADR-220 added for its default is removed: the default io_uring in bind_one, the private UringConfig::by_default field and the quiet fallbacks when a default ring could not be made. An io_uring chosen by the application fails as before when its rings cannot be made. Kept: the io_uring probe is asked once per process. - No public API changes; ADR-220 was never released, so the CHANGELOG entry for it is removed rather than reversed. - The measurements in ADR-220 and BENCHMARKS ("Event loops default to io_uring") still hold for an application that chooses io_uring for event loops:…
