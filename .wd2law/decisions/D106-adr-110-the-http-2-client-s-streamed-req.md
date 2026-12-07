---
id: D106
title: 'ADR-110: The HTTP/2 client''s streamed requests reset, timed and ended with trailers; backpressure per stream; the server''s stream limit, GOAWAY, the connect timeout and ALPN'
status: accepted
owner: lesismal
refs:
    - docs/adr/110-h2-client-streams-backpressure-limits.md
    - ADR-101
    - ADR-108
    - ADR-111
created_at: "2026-11-24T18:00:48+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:27+08:00"
updated_by: lesismal
---

## Context

akit, a reverse proxy built on akio, proxies to HTTP/2 upstreams (h2 and h2c) on akio's H2Client, streaming each exchange as it streams an HTTP/1 one (ADR-101, ADR-108). Its I18 did it with stopgaps; akit's requests A51, A52 and A53 name what H2Client lacked, checked against akio main 4f7169c4 (crates/akio-http/src/h2client.rs):

## Decision

### A51: reset, timeout, trailers, GOAWAY

## Consequences

- akit's I18b drops its stopgaps: a stream given up is reset instead of retiring its connection, open's timeout replaces the per-address tick, request trailers go up, a GOAWAY fails its doomed streams Refused (502 or a retry) and retires the connection (is_open), downloads are held with hold_reads (no HELD_LIMIT), uploads paced by queued_bytes / on_drain, connections sized by max_concurrent_streams, dials bounded by happy_eyeballs, and h2 upstreams fall back to HTTP/1.1 on NotH2. - Behaviour changes, all for the better but visible: REFUSED_STREAM and GOAWAY'd requests fail Refused (not…
