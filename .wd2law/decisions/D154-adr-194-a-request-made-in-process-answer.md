---
id: D154
title: 'ADR-194: A request made in process, answered by a Service'
status: accepted
owner: lesismal
refs:
    - docs/adr/194-serve-local.md
created_at: "2026-11-29T16:01:43+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:30+08:00"
updated_by: lesismal
---

## Context

A member behind NAT dials its manager, and the manager's calls to the member's Admin API arrive over that WebSocket as messages: a method, a path, header fields and a body (fit's I149). fit answers them with its Admin API's http.Handler called in process. akit's Admin API is an akio_http::Service, whose handler takes a Context that only akio-http makes, for a request read off a connection, so akit relayed each call to its own listener on loopback, which forces the API to listen on TCP.

## Decision

akio_http::serve_local(&service, req: Request, reply: impl FnOnce(Response) + Send) and serve_local_with(.., pool: Option<LocalPool>, ..), built on that transport interface with a sink of their own:

## Consequences

- akit answers the manager's linked calls with its Admin API in process and drops the loopback hop (and the need for the API to listen on TCP). - No change to any connection's path: a new sink type and two functions.
