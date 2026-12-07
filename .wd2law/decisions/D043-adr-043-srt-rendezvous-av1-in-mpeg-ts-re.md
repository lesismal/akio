---
id: D043
title: 'ADR-043: SRT rendezvous, AV1 in MPEG-TS, recording to MPEG-TS, HLS SAMPLE-AES'
status: accepted
owner: lesismal
refs:
    - docs/adr/043-media-srt-rendezvous-av1-ts-sample-aes.md
    - ADR-034
created_at: "2026-11-19T01:32:10+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:24+08:00"
updated_by: lesismal
---

## Context

akio-media listed as unsupported: HLS SAMPLE-AES / CBCS, SRT rendezvous, VP8 / VP9 / AV1 in MPEG-TS, recording to MPEG-TS and transcoding.

## Decision

All additions are additive.

## Consequences

- SRT peers behind NATs can meet; tested against libsrt 1.5.4 (srt-live-transmit from Debian's srt-tools in Docker, tests/srt_rendezvous.rs): akio pulls what srt-live-transmit relays from ffmpeg and pushes a stream it writes to a file that ffprobe / ffmpeg decode, clear and encrypted, and two akio engines meet each other; unit tests run both cookie orders, a lost AGREEMENT, lost waves, mismatched passphrases and the timeout. ffmpeg's mode=rendezvous binds to the URL's address and connects to the same address, so it cannot meet a peer on another host or port and is not used. - AV1 goes out…
