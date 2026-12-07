---
id: D169
title: 'ADR-209: Expect: 100-continue in the HTTP/1 client, and the server''s 100 Continue in its turn'
status: accepted
owner: lesismal
refs:
    - docs/adr/209-expect-continue.md
    - ADR-101
    - ADR-108
created_at: "2026-11-30T17:41:26+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:30+08:00"
updated_by: lesismal
---

## Context

A Stream Load goes to a frontend, which answers 307 with a backend's address without reading the body; the client sends the request again, to the backend. With Expect: 100-continue a client sends the head alone and the body only after 100 Continue, so a load (up to akit's max_request_bytes, 16 MiB) crosses the network once. akio's HTTP/1 client sent the body with the head whatever the fields said and skipped interim responses, so every load through a frontend sent its body twice, and the frontend had to read or drop a body it did not want. akit's stopgap sends the field (the frontends require…

## Decision

**Client** (akio_http::client, HTTP/1):

## Consequences

- akit's akit-sync-doris sets one second (fib's default) and drops its stopgap: a load redirected by a frontend sends its body once, to the backend. - A request with the field and a wait costs one extra timer arm and a copy of the body kept until it is sent (the body is copied into the request bytes today anyway); no other request changes. The server's change costs a response position per Expect: 100-continue request. - Tests (crates/akio-http/tests/expect_continue.rs): the body waits for 100; a final status first skips it and closes; a redirect before the body sends it once, to the target;…
