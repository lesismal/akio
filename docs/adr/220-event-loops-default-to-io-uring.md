# ADR-220: Event loops default to io_uring on Linux

English | [简体中文](220-event-loops-default-to-io-uring.zh-CN.md)

Status: superseded by ADR-224 (2026-12-02; never released): epoll is the default, io_uring only where it is chosen. Was: accepted (2026-12-01), superseding Decision (2) of ADR-217.

## Context

A TCP or Unix-domain listener that does not choose its backend has run on epoll (kqueue on
macOS) since ADR-004. io_uring has been available with `.backend(Backend::IoUring(..))` and the
diagnostic knob `AKIO_DEFAULT_BACKEND=uring` (ADR-029). Work stealing, the default scheduling
since ADR-104, runs on epoll only, so this concerns listeners with event loops: those that call
`.scheduling(Scheduling::EventLoops)`, or all listeners under `AKIO_DEFAULT_SCHEDULING=event-loops`.

Two same-run HttpArena A/Bs on gpu51 compared the same event-loop build on both backends:

- ADR-216's addendum (`main` with io_uring's timers fired within a batch), io_uring against epoll:
  `async` 1.229× (798k against 649k), `baseline` 1.133× (p99 7.1 → about 4 ms), `echo-ws`
  1.06–1.12×, `pipelined` 1.066×, `json-comp` 1.05–1.06×.
- ADR-217 (large queues written from the loop), io_uring against epoll on 21 profile and
  connection-count cases: `echo-ws` 1.06–1.12× (512 connections: 1.46M, 0.97 of aegon's 1.50M),
  `echo-ws-pipeline` 1.06–1.12×, `baseline` 1.13×, `async` 1.35×, `json-comp` 1.04×; about 1%
  behind on `static-h2` (0.98–0.99×), `json-tls` and `static-tls` (0.99×), `baseline-h2` (0.99×)
  and `echo-ws-limited` (0.99–1.00×).

In the profiles of that work, akio's io_uring loop also beat aegon on `baseline` (1.26M against
1.21M) and `limited-conn` (870k against 858k). ADR-217 kept epoll as the default for two reasons:
the 1% on TLS and HTTP/2, and containers that refuse io_uring. Since then the gains on
small-message and plain HTTP/1.1 profiles have held across two independent runs. The 1% losses
sit at the edge of the run-to-run noise (±1%), while the gains are 5–35%. Refusal can be handled
by falling back, which the backend already did for an explicit non-strict choice.

## Decision

1. **On Linux, a TCP or Unix-domain listener with event loops that does not choose a backend runs
   on io_uring** (`UringConfig::default()`, non-strict). This includes accepted and inherited
   sockets, and listeners that share a group (ADR-130). It does not apply to:
   - listeners that call `.backend(..)`;
   - work stealing;
   - BPF steering (`Accel::Ebpf`);
   - UDP and datagram listeners;
   - client-only threads (`dial`);
   - macOS.
2. **It falls back to epoll by itself.** The backend's probe (Linux 5.19+, `io_uring_setup`
   allowed, the opcodes and a provided-buffer ring) now runs once per process. The fallback is
   taken where the probe fails: an old kernel, seccomp, `kernel.io_uring_disabled`. It is also
   taken where the group's rings cannot be made after a successful probe: `ENOMEM` when even the
   256-entry ring of 27b1ef02 fails, or limits. Errors that epoll would meet too (address in use,
   not available, no permission, invalid input) are returned as before. Since the application did
   not ask for io_uring, the fallback is logged at info, not warn. An io_uring the application
   chose keeps its warning and its `strict`.
3. **`AKIO_DEFAULT_BACKEND` still overrides it.** `epoll` now means epoll: it keeps listeners with
   event loops on epoll, where before it was the same as unset. `uring` is unchanged. An unknown
   value is ignored as before, so the new default applies.

## Consequences

- Applications on event loops get the io_uring numbers above without code changes. Applications
  whose profile is TLS-heavy, or that prefer epoll for other reasons (tooling, `strace`-style
  debugging, kernels with io_uring bugs), set `.backend(Backend::Epoll)` per listener or
  `AKIO_DEFAULT_BACKEND=epoll` for the process.
- Behaviour that differs by backend now differs by default for event loops. Two examples: when
  queued bytes leave the count (a ring send counts until its completion is reaped: see the
  `WsSender::queued_bytes` note), and the provided-buffer ring's memory per thread. The workspace
  suite has run on io_uring (`AKIO_TEST_BACKEND=uring`) since ADR-029 and runs there now.
- **Reversible.** To revert, delete the block in `bind_one` that sets `by_default`, and the
  default is epoll again. `AKIO_DEFAULT_BACKEND=epoll` gives the old behaviour without a release.
  No public API changed: `UringConfig` gains a private field, and it is `#[non_exhaustive]`.
- Tests: `default_backend` checks the default with and without the knob: unset or empty gives
  io_uring where the kernel has it, `epoll` gives epoll, unknown values are ignored. gpu51 runs the
  whole workspace under work stealing, with `AKIO_DEFAULT_SCHEDULING=event-loops` (now on
  io_uring) and with `AKIO_DEFAULT_SCHEDULING=event-loops AKIO_DEFAULT_BACKEND=epoll` (the old
  event-loop path, still covered).

## Alternatives considered

- **Keep epoll, document io_uring** (ADR-217's decision). It leaves 5–35% on the table for
  everyone who does not read the tuning chapter, to avoid about 1% on TLS profiles.
- **Choose per protocol** (io_uring unless the listener serves TLS). The backend is chosen at bind
  time, before the acceptor's protocol is known. A listener may serve both, and the 1% is within
  noise.
- **io_uring for work stealing too.** Work stealing's workers poll epoll by design (ADR-104). An
  io_uring variant is a design of its own, not a default.
- **Strict by default** (fail where io_uring is refused). Containers commonly refuse it, and a
  default that fails to start there would be worse than epoll.
