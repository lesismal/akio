---
id: D140
title: 'ADR-180: Connection handles, close deadlines and a listener''s accept and close hooks'
status: accepted
owner: lesismal
refs:
    - docs/adr/180-connection-handles-and-accept-hooks.md
    - ADR-099
    - ADR-103
    - ADR-155
created_at: "2026-11-26T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:29+08:00"
updated_by: lesismal
---

## Context

fit's console (and, since fit's I161, its Admin API) bounds the connections of clients that have not logged in: one is closed 5 s after it was accepted, whatever it sends, until a request with a valid session comes; from then on it is kept for 2 minutes between requests, and put back on the 5 s rule when its session ends. When max_conns are open, a new connection closes the oldest unauthenticated one of the client holding the most, rather than being refused. akit is to do the same on akio.

## Decision

1. **ConnHandle (akio-core, re-exported by akio)**: a cloneable, Send + Sync handle to a connection without its handler type, on the same Arc<ConnInner> as Conn<H>: id, is_open, local_addr, peer_addr, close, set_idle_timeout (ADR-155's, same backends and errors), and a close deadline. Equal and hashed by connection. Conn::handle() makes one. Like Conn, it never touches a recycled descriptor; once the connection is closed its calls do nothing or return Error::Closed. 2. **A close deadline: close_at(Instant), close_after(Duration) and cancel_close().** The connection is closed at the deadline…

## Consequences

- akit's console and Admin API keep fit's rules: on_accept records each connection with its client and sets close_after(5 s); a request with a valid session calls cancel_close and set_idle_timeout(2 min), and the end of the session close_after(5 s) again; past max_conns, on_accept closes the oldest unauthenticated connection of the client holding the most; on_close takes connections out of the table. Its stopgap (the Admin API's bounds on the console) goes. - Tests (akio conn_handle, akio-http connection_handle, on every backend the suites run): a table kept by the hooks, closing from another…
