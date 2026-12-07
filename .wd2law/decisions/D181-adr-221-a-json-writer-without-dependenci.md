---
id: D181
title: 'ADR-221: A JSON writer without dependencies in akio-http'
status: accepted
owner: lesismal
refs:
    - docs/adr/221-json-writer.md
created_at: "2026-12-01T21:44:49+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:31+08:00"
updated_by: lesismal
---

## Context

json-h2c sends GET /json/{count}?m=M over HTTP/2 cleartext: the first count items of a dataset, each with a computed total, serialized per request. Profiling akio and aegon on gpu51 under the same load (h2load, 1,024 connections, 32 streams each, perf on the server) showed the gap was not in akio:

## Decision

akio_http::json, a module that writes JSON into a Vec<u8>, with no dependencies and no unsafe (akio-http keeps #![forbid(unsafe_code)]).
