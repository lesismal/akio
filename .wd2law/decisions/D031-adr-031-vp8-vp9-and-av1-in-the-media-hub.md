---
id: D031
title: 'ADR-031: VP8, VP9 and AV1 in the media hub, multivariant HLS playlists'
status: accepted
owner: lesismal
refs:
    - docs/adr/031-media-vp8-vp9-av1-multivariant-hls.md
    - ADR-005
    - ADR-016
created_at: "2026-11-18T14:31:07+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:24+08:00"
updated_by: lesismal
---

## Context

ADR-016 left akio-media with two gaps. The hub carried only H.264 and H.265 video: WHIP lines offering VP8, VP9 or AV1 were answered inactive, Enhanced RTMP's vp09 / av01 FourCCs and RTSP's VP8 / VP9 / AV1 rtpmaps were dropped, although akio-rtp has the payload formats and akio-webrtc negotiates them; browsers publish VP8 and VP9 by default and AV1 is the codec of choice for low bitrates. And HLS served only media playlists, one per stream: a player could not choose among renditions of one source (adaptive bitrate) or pick an alternative audio rendition.

## Decision

All additions are additive; the behaviour changes are listed under Consequences.

## Consequences

- Additive public API in akio-media: three Codec variants, Track::video_from_keyframe, Track::codec_string, modules codec::vp8 / codec::vp9 / codec::av1, rtp::Depacketizer::picture_size, hls::{Multivariant, Variant, AudioRendition}, Hls::add_multivariant / remove_multivariant. Code matching Codec exhaustively outside the crate already needed a wildcard (#[non_exhaustive]). - Behaviour changes: webrtc::rtc_config accepts VP8, VP9 and AV1, so WHIP offers with only those are now published instead of refused (406); WHEP offers them. flv::parse_video no longer drops 3 bytes of coded frames of…
