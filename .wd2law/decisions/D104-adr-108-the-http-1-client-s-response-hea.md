---
id: D104
title: 'ADR-108: The HTTP/1 client''s response header and idle timeouts and its cancellation, a server request that hears its client go, and a write timeout changed at run time'
status: accepted
owner: lesismal
refs:
    - docs/adr/108-client-timeouts-cancel-client-gone.md
    - ADR-025
    - ADR-101
    - ADR-110
    - ADR-111
created_at: "2026-11-24T17:02:26+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:27+08:00"
updated_by: lesismal
---

## Context

akit, a reverse proxy built on akio, bounds an upstream exchange as fit does: how long the upstream may take to begin its response (response_header_timeout, answered 504), how long it may go silent mid-body (response_idle_timeout, the response cut short), the exchange in all (response_timeout), and how long a client may leave a response unread (write_stall_timeout). It also gives an upstream request up when its client goes (fit's OnCancel). akit's requests A36, A37 and A38 name what akio lacked for that:

## Decision

### A36: response header and idle timeouts (akio-http client)

## Consequences

- akit's I17b can set response_header_timeout and response_idle_timeout per proxied request (504 on HeaderTimeout, a cut response on IdleTimeout), give every upstream request a CancelToken cancelled from on_gone (and not count it against the upstream's health), and apply limits.write_stall_timeout with Live::set_write_timeout at start and on reload. - Costs: ClientConn carries one more Option<Arc> and an Option<Duration>, and checks one branch per read; a request carries three more fields. HTTP/1's responder keeps its size, an HTTP/2 stream grows by one Option<Waiter>, akio-core's…
