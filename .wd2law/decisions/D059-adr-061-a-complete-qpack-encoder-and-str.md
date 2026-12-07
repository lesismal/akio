---
id: D059
title: 'ADR-061: A complete QPACK encoder and streamed responses on the HTTP/3 client'
status: accepted
owner: lesismal
refs:
    - docs/adr/061-qpack-encoder-h3-streamed-responses.md
    - ADR-011
created_at: "2026-11-20T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:25+08:00"
updated_by: lesismal
---

## Context

ADR-011 gave akio-h3 a QPACK dynamic table on both sides, but this side's encoder stayed a subset of RFC 9204: it inserted with static name references or literal names only, never used the Duplicate instruction, never referenced a name in its own table, and referenced only entries the peer had acknowledged, so the blocked-streams budget the peer grants (SETTINGS_QPACK_BLOCKED_STREAMS) went unused and a field was compressed only from the message after the acknowledgement of the one that inserted it. The client buffered every response (H3Client::request, bounded by max_body_bytes), while the…

## Decision

### 1. The encoder (akio-h3, qtable::Encoder)

## Consequences

- Public API, additions only: H3Client::open, H3Event, H3Upload::hold_reads, H3Upload::cancel (akio-h3); Connection::hold_reads (akio-quic). api/akio-h3.txt and api/akio-quic.txt gain only these lines. - Benchmarks (gpu51, quic-bench h3 5 64, CPUs 2-5, two same-run A/Bs of 7 alternating rounds against main b22519ae, through quiet.sh): default configuration (encoder off) at parity, 0.997x and 1.001x in two runs (0.999x over all 14 rounds, 863.9k vs 864.8k req/s; the client's request path only gained a check for streamed responses); with both encoders on, 0.991x of the previous encoder with…
