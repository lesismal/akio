---
id: D093
title: 'ADR-097: A sans-io reader of MP4 files and an HLS segment planner (akio-media mp4)'
status: accepted
owner: lesismal
refs:
    - docs/adr/097-mp4-file-reader-segment-planner.md
created_at: "2026-11-23T18:08:06+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:26+08:00"
updated_by: lesismal
---

## Context

akit (the Rust counterpart of fit) serves a media library as video on demand: it cuts HLS segments (fMP4 or MPEG-TS) out of progressive MP4 files at keyframes, without transcoding, and plays files into the hub as channels. This is akit's request A7, the counterpart of fit's A64 in fib (media/mp4).

## Decision

### 1. A new module akio_media::mp4, sans-io

## Consequences

- akit can serve MP4 files as HLS (or feed their packets to the hub) without transcoding, with all file I/O on its own threads. - fmp4::Muxer::set_next_sequence is a new public method; nothing else outside mp4 changes. - AC-3 / E-AC-3 tracks are indexed but not carried; adding them is a codec change across the muxers (TS stream types 0x81 / 0x87, ac-3 / ec-3 entries).
