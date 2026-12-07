---
id: D107
title: 'ADR-111: The HTTP/2 client heeds the response header and idle timeouts and CancelToken'
status: accepted
owner: lesismal
refs:
    - docs/adr/111-h2-client-header-idle-timeouts-cancel.md
    - ADR-108
    - ADR-110
created_at: "2026-11-24T18:45:03+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:27+08:00"
updated_by: lesismal
---

## Context

ADR-108 (akit's A36, A37) gave akio's HTTP/1 client a request's response_header_timeout, response_idle_timeout and cancel (CancelToken), and left H2Client out: it ignored the three fields. ADR-110 (A51) gave H2Client's requests a reset (H2Stream::cancel) and the whole request's ClientRequest::timeout. akit proxies to HTTP/2 upstreams with fit's same header and idle timeouts and gives a request up when its client goes, wherever the request is; its I17b checked each h2 stream for its head, its silence and its token on a per-address tick of 100 ms, and gave a late stream up by retiring its whole…

## Decision

H2Client::request and H2Client::open heed the request's three fields:

## Consequences

- akit's I18b drops the per-address tick that checked each h2 stream for its head, its silence and its token: a stream given up for one of them is reset, its connection left to the others. - Costs: StreamCtl grows by two Option<Duration>s, a byte and a u64; a DATA frame reads one field and, with an idle timeout, reads the clock and stores it; a request with a header timeout arms one timer job, a streamed response with an idle timeout about one per timeout's length; a request with a token takes the token's lock once. Without the fields nothing is armed. Not measured (rule 20): a benchmark task…
