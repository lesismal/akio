---
id: D126
title: 'ADR-130: Listeners of one backend share an I/O thread group'
status: accepted
owner: lesismal
refs:
    - docs/adr/130-shared-io-groups.md
    - ADR-004
    - ADR-028
    - ADR-088
    - ADR-099
    - ADR-104
created_at: "2026-11-25T23:45:15+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:28+08:00"
updated_by: lesismal
---

## Context

ADR-004 lets each listener pick its backend, and the engine has so far given every listener a group of I/O threads of its own, one per core by default (Listener::threads). A service with an HTTP port, a gRPC port and an admin port on 8 cores therefore ran 24 I/O threads, three per core, each set idle most of the time and all of them competing for the same cores when busy. Nothing requires it: an epoll/kqueue loop can poll any number of listening sockets, and listeners on the same backend differ only in their acceptor, their accept filter and whether they are Unix-domain sockets. Only…

## Decision

1. **Listeners share by default.** At build time and in Engine::add_listener, a TCP listener (bound, inherited or Unix-domain) joins the engine's shared group for its key: backend, scheduling and accept-time balancing (Balance). The engine creates that group with the first listener of the key and sizes it with EngineBuilder::io_threads(n) (default: one per core). One HTTP and one gRPC listener on 8 cores now run 8 I/O threads, not 16. With work-stealing scheduling (ADR-104) the key is the resolved WorkStealingConfig (pollers and workers), which also sizes the group: listeners with one…

## Consequences

- Fewer threads by default: one set per backend instead of one per listener, so the cores are not oversubscribed by idle loops and a busy listener can use every thread. - Less isolation by default: a slow inline handler of one listener delays the connections of the others on its thread. Blocking work belongs on the logical pool anyway (rules §1, handlers_on_logical_pool); Listener::dedicated() restores isolation. - Listeners with explicit threads(n), the common case in tests and tuned deployments, behave exactly as before. - set_threads on one listener can now change the threads of others;…
