---
id: D034
title: 'ADR-034: HLS encryption and recording in the media hub'
status: accepted
owner: lesismal
refs:
    - docs/adr/034-media-hls-encryption-recording.md
created_at: "2026-11-18T22:47:36+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:24+08:00"
updated_by: lesismal
---

## Context

akio-media listed two gaps that keep it out of common deployments. HLS was served in the clear: a paid or private stream needs at least EXT-X-KEY:METHOD=AES-128, the one encryption every HLS player (Safari, hls.js, ExoPlayer, ffmpeg) supports without DRM, with keys an application hands out to the viewers it chooses and rotates. And a hub stream could not be written to disk, which every streaming server is asked for (archives, compliance, VOD from live). akio-crypto had AES with CTR and GCM, but no CBC.

## Decision

All additions are additive.

## Consequences

- An encrypted stream plays in every HLS player without DRM; keys can be rotated and authorized per request, or served by the application. Tested: unit tests (ciphertext of segments and parts against the unencrypted stream, rotation, key tags around maps and discontinuities, provider URIs, incremental encryption against one-shot) and tests/hls_encryption.rs (MPEG-TS and fMP4, plain and LL-HLS: key requests refused without the header the provider wants, each segment and part decrypted with the served key, ffmpeg decoding the live encrypted playlist with -headers and every decrypted segment). -…
