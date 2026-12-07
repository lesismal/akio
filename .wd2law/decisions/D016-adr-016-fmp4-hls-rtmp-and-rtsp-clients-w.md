---
id: D016
title: 'ADR-016: fMP4 HLS, RTMP and RTSP clients, WebRTC media in the media hub'
status: accepted
owner: lesismal
refs:
    - docs/adr/016-media-fmp4-clients-webrtc.md
    - ADR-005
created_at: "2026-11-17T23:46:40+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

akio-media (M7) left four gaps listed in DEV-PLAN: HLS only produced MPEG-TS segments, so players and CDNs that want CMAF (and Opus or HEVC in fragmented MP4) could not use it; the hub could serve RTMP and RTSP but not relay to or from another server, because there was no RTMP or RTSP client; and WHIP/WHEP was signalling only (NoMedia answered 501), although akio-webrtc carries H.264, H.265 and Opus. WebRTC viewers also need a way to ask the publisher for a keyframe (PLI), which the hub had no path for.

## Decision

All additions are additive; existing behaviour and defaults are unchanged.

## Consequences

- Additive public API in akio-media (new modules fmp4, rtmp::client, rtsp::client, webrtc behind a feature; new fields in HubConfig and HlsConfig, both #[non_exhaustive]; a defaulted trait method on WebRtcSession). The API snapshot covers the webrtc feature. - New fuzz targets: fmp4_demux, rtmp_client, rtsp_client. - The hub, HLS and the clients keep every buffer bounded with a default and every exchange under a timeout (rules 7 to 10). - akio-webrtc fix found on the way: Endpoint::config, close_on_disconnect and connect_timeout always panicked after bind; they now apply to peers created…
