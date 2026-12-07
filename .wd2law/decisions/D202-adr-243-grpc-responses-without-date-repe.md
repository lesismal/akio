---
id: D202
title: 'ADR-243: gRPC responses without date; repeated HPACK literals compared, not decoded'
status: accepted
owner: lesismal
refs:
    - docs/adr/243-grpc-no-date-hpack-memo.md
    - ADR-207
    - ADR-217
    - ADR-238
created_at: "2026-12-04T16:35:32+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:32+08:00"
updated_by: lesismal
---

## Context

In the 2026-12-03 HttpArena rerun (median of 3), aegon led akio on three groups of profiles:

## Decision

1. **akio-grpc leaves date out of its responses by default** (GrpcServer::date_header(bool), default false). gRPC's wire format ([PROTOCOL-HTTP2](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md)) defines the response headers as :status, content-type, the encodings and custom metadata, and grpc-go, grpc-java and gRPC C-core send no date. true gives every response one. A date the handler sets with Sink::set_header is still sent. 2. **Response::set_date_header(bool) / date_header()** in akio-http: a response that should go without the automatic date says so, on HTTP/1, HTTP/2 and…

## Consequences

Same-run A/Bs on gpu51 (quiet.sh, 3 rounds, order rotated; event loops on io_uring, the akio-tuned entry's setup).
