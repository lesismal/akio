---
id: D194
title: 'ADR-235: No QPACK dynamic table for the peer''s encoder by default'
status: accepted
owner: lesismal
refs:
    - docs/adr/235-qpack-decoder-table-off.md
    - ADR-102
created_at: "2026-12-03T13:44:25+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:32+08:00"
updated_by: lesismal
---

## Context

H3Config::qpack_max_table_capacity and H3ClientOptions::qpack_max_table_capacity set the SETTINGS_QPACK_MAX_TABLE_CAPACITY that this side's decoder advertises: how much dynamic table the peer's encoder may fill. Both defaulted to 4096. A peer that uses the table, such as h2load-h3 (nghttp3) or a browser, then inserts the fields it repeats, sends the inserts on its encoder stream, and tracks this side's acknowledgments on the decoder stream. quiche and fib advertise 0 by default.

## Decision

qpack_max_table_capacity defaults to 0 on the server (H3Config) and the client (H3ClientOptions), so the peer's encoder uses only static references and literals. The setting is still sent explicitly (SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0) and remains configurable; 4096 is the usual value for an application that wants to save request bytes.

## Consequences

- Same-run A/B on gpu51 against main, with fib alongside (3 rounds in turned order; BENCHMARKS, "HTTP/3 against fib"): baseline-h3 1,982,646 → 2,036,528 req/s (+2.7%; fib 2,090,307), static-h3 396,698 → 400,343 (+0.9%; fib 400,061). Server CPU per request +4.7%. - quic-bench h3 (akio client and server, 64 in flight): 704,313 → 840,801 req/s (+19%). The client's encoder was already off, so the difference is the server's encoder, which no longer inserts into the client's table or tracks its acknowledgments. - Requests from a client that uses the table are about 37 bytes larger on the wire. - An…
