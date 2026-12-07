---
id: D084
title: 'ADR-086: RFC 6679 "ice" and "leap" ECN initiation, the remote''s ect=, retrying ECN, latching RTCP''s DTLS and the DTLS client'
status: accepted
owner: lesismal
refs:
    - docs/adr/086-webrtc-ecn-initiation-retry-dtls-latching.md
    - ADR-077
    - ADR-082
created_at: "2026-11-22T17:53:34+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:26+08:00"
updated_by: lesismal
---

## Context

ADR-082 left these WebRTC items open:

## Decision

### 1. Initiation methods (akio-ice ecn.rs; akio-webrtc rtc/ecn.rs, rtc/ecn_fb.rs)

## Consequences

- **Defaults** are unchanged. - With ECN marking on and ICE, offers say ice,rtp and a=ice-options:... rtp+ecn. Browsers ignore both: Chrome 157 with ecn.sh still validates the path over RFC 8888. - Remotes with RFC 6679 now get their ect= honoured. - **Tests** (simulated network): - "ice" verifies a path with one marked STUN check, before any RTP is marked, and fails a clearing path without marking RTP. - "leap" marks every packet with RFC 8888, with RFC 6679 over ICE, and with RFC 6679 without ICE, and still fails on a clearing path. - "rtp" without ICE. - The remote's ect=0 makes an Ect1…
