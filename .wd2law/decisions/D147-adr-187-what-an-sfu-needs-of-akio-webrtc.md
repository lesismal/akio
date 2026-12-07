---
id: D147
title: 'ADR-187: What an SFU needs of akio-webrtc: RTP forwarding, a receive cap, consent timeouts'
status: accepted
owner: lesismal
refs:
    - docs/adr/187-webrtc-sfu.md
created_at: "2026-11-27T10:53:44+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:29+08:00"
updated_by: lesismal
---

## Context

akit's WHIP/WHEP media server (I113) does what fit's does on pion: it answers a publisher with one codec of each kind and the stream's viewers with the same codecs, forwards the publisher's RTP packets to every viewer as they arrive (pion's TrackLocalStaticRTP.WriteRTP: the viewer track's SSRC and payload type, the header extensions mapped by URI), tells the publisher max_bitrate once a second as REMB, and ends a session whose peer has been silent for ice_timeout (ICEDisconnectedTimeout / ICEFailedTimeout). akio-webrtc had RTP mode for receiving (on_rtp), but sent media only as samples it…

## Decision

1. **Peer::write_rtp(mid, &RtpPacket)** writes a packet received in RTP mode as it is. It goes out with the line's own SSRC, the payload type negotiated on that line for the packet's codec (the first of that codec; a viewer answered with the publisher's codecs has just those), the packet's payload and marker, and the extensions akio-rtp knows (audio level, video orientation, transmission offset, playout delay) under the line's own extension ids: "mapped by URI" falls out of carrying values, not ids. MID, RID and the send-time extensions (abs-send-time, transport-wide sequence number) are this…

## Consequences

- akit's media server runs publishers in RTP mode and writes each packet to the viewers of its stream from the publisher's on_rtp, on the I/O thread that received it: per viewer a header rewrite, a copy into the history and an SRTP seal. A viewer's on_keyframe_request is passed to the publisher (request_keyframe), throttled by akit as fit does; max_bitrate becomes set_receive_bitrate_cap (akit keeps its two-second token bucket for what passes it anyway); ice_timeout becomes set_ice_timeouts(min(8 s, ice_timeout), ice_timeout) on each session's configuration. - Header extensions akio-rtp does…
