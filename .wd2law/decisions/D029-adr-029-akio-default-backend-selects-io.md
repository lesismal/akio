---
id: D029
title: 'ADR-029: AKIO_DEFAULT_BACKEND selects io_uring for listeners without a backend'
status: accepted
owner: lesismal
refs:
    - docs/adr/029-default-backend-env.md
    - ADR-004
created_at: "2026-11-17T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

A listener's backend is chosen in code (Listener::backend, ADR-004); without that call it is epoll (kqueue on macOS). The test suite runs the engine on io_uring through AKIO_TEST_BACKEND=uring, but that variable is read by the individual test files, which then call .backend(..) themselves. Programs that never choose a backend, the book's guide-* examples among them, therefore cannot be run on io_uring without editing them. Running every guide example on epoll and on io_uring (book/check-guides.sh) needs a switch outside the program.

## Decision

akio::Engine::build reads AKIO_DEFAULT_BACKEND once per build, on Linux only:

## Consequences

- AKIO_DEFAULT_BACKEND=uring book/check-guides.sh runs every guide example on io_uring; the script fails an example whose engine fell back to epoll. - Hot path: the variable is read in build only. On gpu51 the release echo binaries built from main and from this change have identical akio_core / akio_epoll machine code (54,412 instructions, addresses normalized); a same-run echo A/B (12 rounds) was within the machine's noise (total 0.98x, rounds 0.83-1.11x). - Test: crates/akio/tests/default_backend.rs (Linux) runs child processes with the variable unset, epoll, uring, io_uring and an unknown…
