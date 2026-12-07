---
id: D041
title: 'ADR-041: In-house brotli and Zstandard, in certificate compression and HTTP'
status: accepted
owner: lesismal
refs:
    - docs/adr/041-brotli-zstd.md
created_at: "2026-11-19T02:14:17+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:24+08:00"
updated_by: lesismal
---

## Context

akio-tls compressed certificates (RFC 8879) with zlib only, through akio-deflate, because there was no in-house brotli or zstd and the workspace takes no third-party library dependencies. Browsers and CDNs prefer the other two: Chrome offers only brotli, Firefox offers zlib, brotli and zstd, and Cloudflare-style servers send brotli. A client that offers zlib alone gets uncompressed chains from servers that only do brotli, and a server that only does zlib sends Chrome its chain uncompressed. The same holds for HTTP: akio-http's compression middleware answered gzip / deflate only, and its…

## Decision

1. **Two new internal crates**, organised like akio-deflate (pure safe Rust, no dependencies, #![forbid(unsafe_code)], a fuzzing feature for fuzz/, an examples/bench.rs, CLI interop tests that skip when the tool is missing), in the "Internal" tier of docs/api-stability.md: - **akio-brotli** (RFC 7932): decompress(data, limit) (the complete format: window sizes 2^10..2^24, uncompressed and metadata meta-blocks, simple and complex prefix codes, block switching, the four context modes and context maps, NPOSTFIX/NDIRECT distances, the static dictionary with its 121 transforms) and compress(Level,…

## Consequences

- Clients with compression on (certificate_compression(true)) receive compressed chains from servers that do only brotli or zstd; servers save the most bytes each client allows. The first handshake per certificate and algorithm pays the compression once. - Tests: all 44 streams of brotli's tests/testdata (23 committed); zstd's golden-decompression (4), golden-decompression-errors (3, rejected) and golden-compression files, and 1000 decodecorpus frames; the brotli and zstd CLIs both ways (every level, window sizes, small blocks, no checksum or content size, concatenated and skippable frames);…
