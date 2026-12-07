---
id: D067
title: 'ADR-069: Streaming, dictionaries and top-level ratios in akio-brotli and akio-zstd'
status: accepted
owner: lesismal
refs:
    - docs/adr/069-brotli-zstd-streaming-dictionaries-ratios.md
    - ADR-041
    - ADR-074
created_at: "2026-11-21T13:59:28+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:25+08:00"
updated_by: lesismal
---

## Context

ADR-041 added akio-brotli and akio-zstd with one-shot APIs only: the output vector is the window, so memory is bounded by the caller's limit, which is what certificate compression and buffered HTTP bodies need. It left out streaming and dictionaries ("nothing in the workspace needs them yet") and did not aim at the reference encoders' ratios: brotli 11 came out 3.5-11% larger than libbrotli on the benchmark corpus, zstd 19 1.3-7.6% larger than libzstd (no block splitting, no static dictionary references, no optimal parsing in zstd). DEV-PLAN lists the three as not done. Constraints: decoding…

## Decision

### 1. Streaming APIs, shaped like akio-deflate's

## Consequences

- Additive API in both crates (Compressor, Decompressor, Flush, Progress, compress_with_dictionary, decompress_with_dictionary; zstd Dictionary, DEFAULT_MAX_WINDOW; new Error variants WrongDictionary, BadDictionary (zstd) and WindowTooLarge (brotli); the enums are #[non_exhaustive]). Snapshots updated. - Output changes: zstd frames at every level may repeat tables (smaller for multi-block inputs), and levels 16-22 parse optimally; brotli 10-11 use static dictionary words. Our decoders, zstd -d, brotli -d, libzstd and brotli-decompressor decode them (tests and fuzz targets). - Ratios, sizes…
