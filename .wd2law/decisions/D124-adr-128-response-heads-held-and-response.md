---
id: D124
title: 'ADR-128: Response heads held, and response bodies filtered, by work done elsewhere'
status: accepted
owner: lesismal
refs:
    - docs/adr/128-held-response-heads-and-body-filters.md
    - ADR-074
    - ADR-109
    - ADR-112
    - ADR-113
    - ADR-116
    - ADR-122
    - ADR-124
    - ADR-125
    - ADR-126
    - ADR-127
created_at: "2026-11-25T17:17:50+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:28+08:00"
updated_by: lesismal
---

## Context

ADR-125 section 5 maps Proxy-Wasm's callbacks onto akio-http's hooks. Its request phase works with what akio-http has (Context::suspend, ADR-109; Context::req_mut, ADR-126). Its response phase does not: proxy_on_response_headers, proxy_on_response_body and proxy_on_response_trailers must run on the plugin's pool (akio_wasm::InstancePool, never on an I/O thread), and a response filter (add_response_filter), a body tap (ADR-116) and a stream coding (ADR-074, ADR-112) all run where the response is written and decide there. fit had the same gap with fib and filled it with fib's A41…

## Decision

Both are built above the transports, in Context's response path: a response's head is settled there for HTTP/1.1, HTTP/2 and HTTP/3 alike, and a BodyStream can be written from any thread, so one implementation serves the three protocols, whole and streamed bodies, and file bodies.

## Consequences

- akit's I72 can call proxy_on_response_headers, _body and _trailers on its pool, over all three protocols, with the guarantees of fit's decision 023 and two it lacked: a local response after the head was held, and a filtered file body. - A filtered response costs a copy of each write into the gate, and a call elsewhere per part of the body that arrives while none is under way; a response with a held head only, a whole one, costs nothing until it goes. - A BodyStream dropped unfinished on HTTP/3 is still not reset when nothing filters it (the transport's BodySink has no Drop): the cut paths…
