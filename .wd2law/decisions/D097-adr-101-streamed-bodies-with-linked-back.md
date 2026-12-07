---
id: D097
title: 'ADR-101: Streamed bodies with linked backpressure: client request bodies as produced, client responses as they arrive, a server request''s hold on its reads and drain notice'
status: accepted
owner: lesismal
refs:
    - docs/adr/101-streamed-bodies-linked-backpressure.md
    - ADR-108
    - ADR-110
created_at: "2026-11-24T12:36:59+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:27+08:00"
updated_by: lesismal
---

## Context

akit, a reverse proxy built on akio, must forward bodies as they arrive and link the two sides' backpressure (rules 4 and 8): while the upstream is behind, stop reading the client; while the client is behind, stop reading the upstream. akit's requests A19, A20 and A21 name what akio-http lacked for that:

## Decision

### A19: a client request body written as it is produced

## Consequences

- akit's I16 can forward bodies as they arrive with linked backpressure on HTTP/1 upstreams: client body → RequestBody paced by queued_bytes / on_drain, the client's reads held with BodyReads; upstream response → ResponseHandler, the upstream's reads held with ResponseBody::hold_reads while the client's BodyStream::queued_bytes is high, resumed from BodyStream::on_drain. - The whole-body client paths are unchanged in behaviour. ClientConn carries three more fields per request; HTTP/2's lock release checks one more vector. Neither was measured (rule 20): a benchmark task should A/B…
