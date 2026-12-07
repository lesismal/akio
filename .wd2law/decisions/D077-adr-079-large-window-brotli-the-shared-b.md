---
id: D077
title: 'ADR-079: Large-window brotli, the shared brotli framing format, and custom word lists in the encoder (RFC 9841)'
status: accepted
owner: lesismal
refs:
    - docs/adr/079-brotli-large-window-framing-custom-words.md
    - ADR-069
created_at: "2026-11-22T18:24:18+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:26+08:00"
updated_by: lesismal
---

## Context

ADR-069's note of 2026-11-22 implemented RFC 9841's serialized shared dictionaries in akio-brotli: both decoders resolve custom word lists, custom transforms and context-dependent dictionaries, cross-checked against Google's libbrotli built with BROTLI_EXPERIMENTAL. It left three parts of RFC 9841 open:

## Decision

1. **Large window, decoders.** decompress_large_window(data, limit) and Decompressor::large_window(true) accept the large-window header besides the regular ones; decompress and a default Decompressor still refuse it, as Google's decoder does without BROTLI_DECODER_PARAM_LARGE_WINDOW (such streams are not RFC 7932). As Google's decoder, the window is 2^10..2^30 (RFC 9841 allows decoders without 64-bit distances to stop there), the bit after 0x11 must be zero, a simple prefix code's distance symbols take the bits of the full alphabet (8 with NPOSTFIX = NDIRECT = 0), and a complex code's lengths…

## Consequences

- Large-window streams interoperate with Google's brotli both ways (its CLI's --large_window, built from source in Docker on gpu51 and Homebrew's 1.2.1): ours at levels 0..11, one-shot and streamed, including distances past 64 MiB (symbols 64 and 65), decode with it; its output at qualities 1..11 and windows 2^24..2^30 decodes with ours. Regular streams decode as before; one-shot output is unchanged at every level. - With custom word lists the encoder's output at level 11 is 7-11% smaller than before on alice29.txt's first 20,000 bytes (words 7,692 → 6,890 bytes, transforms 7,609 → 7,054,…
