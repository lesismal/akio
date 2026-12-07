---
id: D073
title: 'ADR-075: AES-128 I-frame playlists, RTCP sync for RTSP RECORD sessions, query strings on rendition reports'
status: accepted
owner: lesismal
refs:
    - docs/adr/075-media-aes-iframes-record-sync-report-queries.md
    - ADR-070
created_at: "2026-11-22T00:59:57+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:25+08:00"
updated_by: lesismal
---

## Context

ADR-070 left three gaps in akio-media:

## Decision

1. **AES-128 I-frames are resources of their own.** With iframe_playlist and AES-128, each I-frame (the same bytes as the range ADR-070 names: PAT, PMT and the keyframe's PES in MPEG-TS; the keyframe's moof + mdat fragment in fMP4) is encrypted whole when its segment is closed, with the segment's key, CBC with PKCS #7, the IV being the I-frame's number, which is its media sequence number in the I-frame playlist (no IV attribute, as RFC 8216 5.2 has for segments). It is served at /<path>/iframe-<n>.ts (.m4s; single byte ranges answered as for segments) and listed without EXT-X-BYTERANGE, after…

## Consequences

- Tests (cargo test -p akio-media): AES-128 I-frame playlists in both formats with and without parts and with key rotation, every iframe-<n> decrypting with its segment's key and the IV of its number to exactly the range the unencrypted stream's playlist names, segments unchanged, the stream's byte count including the sealed I-frames; clear I-frame playlists no longer start with a needless EXT-X-KEY:METHOD=NONE; the hub's floor (GOP replay, live start, a new publish, a later jump); rendition reports with the request's query (directives removed, quotes dropped); RECORD sessions fed sender…
