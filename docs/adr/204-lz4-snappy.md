# ADR-204: LZ4 and Snappy codecs

English | [简体中文](204-lz4-snappy.zh-CN.md)

Status: accepted (2026-11-30). akit's A330.

## Context

Kafka's record batches name one of four codecs in their attributes: gzip, snappy, lz4 and zstd.
A client has to read all four, whatever its own producers chose, and `lz4` is the default of
fit's Kafka sink. Kafka's LZ4 is the LZ4 frame format: an xxHash32 header checksum, blocks that
are independent or linked, and optional block and content checksums. Its Snappy is written in
xerial's framing (snappy-java's `SnappyOutputStream`: a magic, two version words, then raw blocks
each after its length), and readers take raw Snappy as well. Pulsar compresses a payload with a
raw LZ4 block, raw Snappy, zlib or zstd. akio had DEFLATE, zstd and Brotli, but not LZ4 or Snappy.

## Decision

Two new internal crates in safe Rust (`#![forbid(unsafe_code)]`) with no dependencies, like
akio-deflate and akio-zstd.

**`akio-lz4`**
- `compress_frame(data)`: what Kafka's Java client writes. Independent 64 KiB blocks, with only
  the header checksum. A block that does not shrink is stored as it is.
- `decompress_frame(data, limit)`: reads any frame `lz4(1)` writes:
  - Block sizes of 64 KiB to 4 MiB, independent or linked.
  - The content size, block checksums and content checksum, each checked when present.
  - Several frames in a row, with skippable frames between them.
  - A frame announcing more than `limit` is refused before decoding. Every block is checked
    against the limit and against the frame's block size before it is written.
  - It refuses:
    - Frames that need a dictionary.
    - The legacy format (`lz4 -l`).
    - Empty input.
    - A match in an independent block that reaches before that block.
- `compress_block(data)`, `compress_block_bound(n)` and `decompress_block(data, out_len_limit)`:
  one raw block, as Pulsar uses it.
- `xxh32(data, seed)`.

The compressor is LZ4's fast one: a greedy search on a hash of four bytes, with its step growing
after 64 misses. There is no high-compression mode.

**`akio-snappy`**
- `compress(data)`, `decompress(data, limit)`, `decompressed_len(data)` and
  `max_compressed_len(n)`: the raw format. The compressor follows the reference library: 64 KiB
  fragments compressed apart, and matches skipped faster the longer none is found. The decoder
  checks the header's length against `limit` before it allocates, and refuses output that differs
  from that length.
- `compress_xerial(data)`: 32 KiB blocks, snappy-java's default.
- `decompress_any(data, limit)`: raw input or input in xerial's framing, told apart by the
  framing's magic, as Kafka's clients do. Each framed block is checked against what is left of
  the limit. A framed stream must hold its 16-byte header and whole blocks; the version words are
  not checked.

Snappy's own framing format (the `sNaPpY` stream with CRC-32C checksums) is not implemented,
because neither Kafka nor Pulsar uses it.

**Tests**
- Frames written by `lz4(1)` v1.11.1 with each block option. The first block of its HC frame is
  also read as a raw block.
- Streams written by klauspost/compress v1.20.3: `snappy.Encode`, and `xerial.Encode`, which
  writes snappy-java's framing. The small ones match ours byte for byte.
- Each element encoding in Snappy's format description, built by hand.
- Interop with the `lz4` CLI in both directions when it is installed.
- Round trips; truncation, bit flips and bombs.

**Fuzz targets**
- `lz4_frame`, `lz4_block` and `lz4_roundtrip`, with `lz4_flex` as the differential reference.
- `snappy_decompress` and `snappy_roundtrip`, with `snap` as the differential reference.
- Their seed corpora are replayed by the unit tests.

## Consequences

- akit's Kafka client reads and writes all four of Kafka's codecs, and its Pulsar client reads
  and writes LZ4 and Snappy payloads, without a C library or a dependency.
- The compressors are not benchmarked against liblz4 or the reference Snappy. On the test text,
  the frame is within 3% of `lz4 -1`'s size, and the raw Snappy within 9% of klauspost's
  (whose encoder searches harder than the reference).
- Both crates are internal (docs/api-stability.md). akit uses them directly, as it uses
  akio-zstd.
