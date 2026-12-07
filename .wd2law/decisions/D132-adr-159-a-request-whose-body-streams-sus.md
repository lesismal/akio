---
id: D132
title: 'ADR-159: A request whose body streams, suspended with its reads held'
status: accepted
owner: lesismal
refs:
    - docs/adr/159-suspended-streamed-bodies.md
    - ADR-109
created_at: "2026-11-26T01:43:37+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:28+08:00"
updated_by: lesismal
---

## Context

ADR-109 lets a middleware suspend a request (Context::suspend) while it waits (a password checked on the pool, an authorization server), then resume it into the next middleware and the handler. It refused a request whose body streams to its handler (BodyMode::Stream): the server feeds the body to the context it called after call returns, so that context cannot move. A middleware that cannot know at body_mode whether it will suspend must then ask for every body whole, within max_body_bytes: akit's forward_auth, basic_auth, jwt and WebAssembly plugins do, so the proxy behind them loses its…

## Decision

Context::suspend suspends a request whose body streams. The context the server keeps stays where it is and goes on being fed the body; it passes the body on, through a relay, to the context resumed from the suspension:

## Consequences

- akit's forward_auth, basic_auth, jwt and the WebAssembly plugins stop asking for bodies whole: a request whose body streams is suspended with its reads held, and the proxy behind them streams the upload once the check let it through. - A sink registered on a resumed context may run on the resuming thread (for what was kept) and then on the connection's thread; a sink is Send and called by one thread at a time, as before.
