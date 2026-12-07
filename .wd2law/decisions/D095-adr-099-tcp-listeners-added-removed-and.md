---
id: D095
title: 'ADR-099: TCP listeners added, removed and drained at run time, and a filter on accepted connections'
status: accepted
owner: lesismal
refs:
    - docs/adr/099-runtime-listeners-accept-filter.md
    - ADR-001
    - ADR-028
    - ADR-029
    - ADR-178
created_at: "2026-11-23T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:27+08:00"
updated_by: lesismal
---

## Context

A gateway reloads its configuration without a restart: listeners appear, disappear or change their TLS settings, and the connections of a listener that goes away either keep running or are drained. fib, under fit, has AddBinding, RemoveBinding and ShutdownBinding for that, and Binding.Filter for allow / deny lists checked on accept. akit, the Rust counterpart of fit on akio, asked for both (akit docs/akio-api-requests.md, A1 and A3).

## Decision

### Listener ids

## Consequences

- Additive API in akio: ListenerId, ListenerInfo, Engine::{add_listener, remove_listener, shutdown_listener, listeners, set_listener_threads, set_listener_filter, clear_listener_filter}, EngineBuilder::max_listeners, Listener::filter; in akio-core the counter filtered and the hidden Group methods, AcceptFilter, FilterCell and FilterView; hidden Telemetry::unregister_loops. - No change on the read / write path. Accept gains a branch and, on listener groups, one atomic load. - wait on an engine without listeners blocks until shutdown (it returned at once).
