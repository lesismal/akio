---
id: D068
title: 'ADR-070: Reconnecting RTMP / RTSP clients, RTCP A/V sync, HLS I-frame playlists, rendition reports, session keys, H.265 cbcs'
status: accepted
owner: lesismal
refs:
    - docs/adr/070-media-reconnect-av-sync-iframes-hevc-cbcs.md
    - ADR-016
    - ADR-031
    - ADR-034
    - ADR-043
    - ADR-075
created_at: "2026-11-21T17:07:09+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:25+08:00"
updated_by: lesismal
---

## Context

After ADR-016, 031, 034 and 043, akio-media still listed as not done: reconnecting RTMP and RTSP clients and RTCP-based A/V sync in the RTSP client (ADR-016), HLS I-frame playlists and rendition reports (ADR-031), EXT-X-SESSION-KEY (ADR-034) and SAMPLE-AES for H.265 (ADR-043).

## Decision

All additions are additive (new config fields default to the old behaviour, but RtspClientConfig::rtcp_sync, which defaults to on).

## Consequences

- Tests (cargo test -p akio-media): RTMP against a scripted server (a pull reconnected three times with its path and subscriber kept and republished, a refusal and a bound on the tries ending it with the path freed, a push resending from a keyframe); RTSP against this crate's server stopped and restarted on the same port (pull over TCP and UDP coming back with H.265 instead of H.264, push over TCP); the recorder lining two tracks up by sender reports that put audio 500 ms after video, early and late (times kept increasing), and following arrival with sync off; I-frame playlists in both…
