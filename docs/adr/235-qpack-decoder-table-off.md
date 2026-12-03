# ADR-235: No QPACK dynamic table for the peer's encoder by default

English | [简体中文](235-qpack-decoder-table-off.zh-CN.md)

Status: accepted (2026-12-03). Changes a default of the QPACK work (ADR-102).

## Context

`H3Config::qpack_max_table_capacity` and `H3ClientOptions::qpack_max_table_capacity` set the
`SETTINGS_QPACK_MAX_TABLE_CAPACITY` that this side's decoder advertises: how much dynamic table
the peer's encoder may fill. Both defaulted to 4096. A peer that uses the table, such as
h2load-h3 (nghttp3) or a browser, then inserts the fields it repeats, sends the inserts on its
encoder stream, and tracks this side's acknowledgments on the decoder stream. quiche and fib
advertise 0 by default.

HttpArena's `baseline-h3` against fib showed what the table costs when the client is the
bottleneck: h2load uses 711–719% of its 8 CPUs against every server. With 4096, h2load's
requests are about 49 bytes each on the wire; with 0, about 86. nghttp3's encoding work
(lookups, inserts, bookkeeping for blocked streams and acknowledgments) costs the client more
CPU than the 37 bytes save it. On the server, the table costs decoding work on every request
and 4 KiB per connection.

## Decision

`qpack_max_table_capacity` defaults to 0 on the server (`H3Config`) and the client
(`H3ClientOptions`), so the peer's encoder uses only static references and literals. The
setting is still sent explicitly (`SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0`) and remains
configurable; 4096 is the usual value for an application that wants to save request bytes.

This is the user's decision ("默认关掉，和 quiche、fib 一致": off by default, as quiche and fib
do), taken with the measured costs in view:
- about 37 more bytes per request from a client that uses the table (86 against 49);
- about 5% more server CPU per request in `baseline-h3`;
- 4 KiB less memory per connection;
- a throughput gain of about 4% in `baseline-h3` in the earlier A/B (+2.7% in the same-run A/B
  before landing).

Unchanged:
- This side's own encoder (`qpack_encoder_capacity`: 4096 on a server, 0 on a client) still
  uses whatever table the peer allows. An akio server therefore still answers a browser or
  h2load with one-byte references for `date`, `content-type` and `server`.
- `qpack_blocked_streams` stays 16; it matters only once a capacity above 0 is set.

## Consequences

- Same-run A/B on gpu51 against main, with fib alongside (3 rounds in turned order; BENCHMARKS,
  "HTTP/3 against fib"): `baseline-h3` 1,982,646 → 2,036,528 req/s (+2.7%; fib 2,090,307),
  `static-h3` 396,698 → 400,343 (+0.9%; fib 400,061). Server CPU per request +4.7%.
- `quic-bench h3` (akio client and server, 64 in flight): 704,313 → 840,801 req/s (+19%). The
  client's encoder was already off, so the difference is the server's encoder, which no longer
  inserts into the client's table or tracks its acknowledgments.
- Requests from a client that uses the table are about 37 bytes larger on the wire.
- An akio client now also advertises 0, so responses from akio to akio carry `date` and other
  repeated fields as literals unless the client raises the capacity.
- A connection holds no decoder table unless one is configured, saving 4 KiB.
- The tests that exercise the dynamic table (`frames`, `features`, `stream_response`) and the
  `qpack` mode of `h3-interop` set the capacity to 4096 themselves.

## Alternatives

- **Turning this side's encoder off as well**: worse than this change in `baseline-h3` (+0.6%,
  against about +4% for the decoder side alone). Every response would then repeat `date`,
  `content-type` and `server` as literals, about three times the response header bytes, and
  the client would decrypt and parse them all.
- **Sending a receive batch's replies together at its end**, so that they fill whole packets as
  fib's do: +0.8% in `baseline-h3` (+4.4% together with this change), but `quic-bench h3` lost
  25%. That held even with the change limited to server connections, because the server's
  replies then waited for the ends of its batches and the pipeline ran in lock step. Not taken.
