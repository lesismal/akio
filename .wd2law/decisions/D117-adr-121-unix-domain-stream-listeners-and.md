---
id: D117
title: 'ADR-121: Unix-domain stream listeners, and a TLS server capped at TLS 1.2'
status: accepted
owner: lesismal
refs:
    - docs/adr/121-unix-listeners-tls12-cap.md
    - ADR-120
created_at: "2026-11-25T00:58:28+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:28+08:00"
updated_by: lesismal
---

## Context

akit (the gateway built on akio) carries over fit's listener settings. Two of them had no akio API (akit's docs/akio-api-requests.md):

## Decision

**A23: Listener::unix.**

## Consequences

- akit's Admin API listens on unix/<path> as fit's does, and the file provider's control socket may too; akit's tls.max_version: 1.2 builds its listener with tls12_only. - Six new unsafe blocks in akio-sys/src/net.rs (bind and listen of the Unix socket, the accept and owning its descriptor, on Linux and macOS), with the invariants of the other sockets there; the Unix socket's creation and address are shared with ADR-120's connect. - Tests: crates/akio-http/tests/unix_listener.rs (requests and the mode, large bodies both ways and a client cut midway, a stale file replaced, one in use and a…
