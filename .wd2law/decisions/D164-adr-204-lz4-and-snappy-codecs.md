---
id: D164
title: 'ADR-204: LZ4 and Snappy codecs'
status: accepted
owner: lesismal
refs:
    - docs/adr/204-lz4-snappy.md
created_at: "2026-11-30T07:11:30+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:30+08:00"
updated_by: lesismal
---

## Context

Kafka's record batches name one of four codecs in their attributes: gzip, snappy, lz4 and zstd. A client has to read all four, whatever its own producers chose, and lz4 is the default of fit's Kafka sink. Kafka's LZ4 is the LZ4 frame format: an xxHash32 header checksum, blocks that are independent or linked, and optional block and content checksums. Its Snappy is written in xerial's framing (snappy-java's SnappyOutputStream: a magic, two version words, then raw blocks each after its length), and readers take raw Snappy as well. Pulsar compresses a payload with a raw LZ4 block, raw Snappy,…

## Decision

Two new internal crates in safe Rust (#![forbid(unsafe_code)]) with no dependencies, like akio-deflate and akio-zstd.

## Consequences

- akit's Kafka client reads and writes all four of Kafka's codecs, and its Pulsar client reads and writes LZ4 and Snappy payloads, without a C library or a dependency. - The compressors are not benchmarked against liblz4 or the reference Snappy. On the test text, the frame is within 3% of lz4 -1's size, and the raw Snappy within 9% of klauspost's (whose encoder searches harder than the reference). - Both crates are internal (docs/api-stability.md). akit uses them directly, as it uses akio-zstd.
