---
id: D039
title: 'ADR-039: FEC, RTCP XR, TMMBR and RFC 8888 feedback in akio-webrtc peers'
status: accepted
owner: lesismal
refs:
    - docs/adr/039-webrtc-fec-xr-tmmbr-ccfb.md
    - ADR-036
created_at: "2026-11-19T01:35:40+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:24+08:00"
updated_by: lesismal
---

## Context

ADR-036 gave akio-rtp RTCP extended reports (RFC 3611), TMMBR / TMMBN (RFC 5104), RTP congestion control feedback (RFC 8888) and FEC (ULPFEC, FlexFEC, RED), but akio-webrtc's peers neither negotiated nor used any of it. Wiring it in means SDP (payload types, an FEC SSRC group, feedback attributes), a FEC rate policy, a receive path that repairs packets before the frame assembler and NACK, and RTCP scheduling. Browsers matter most: anything that changes what a default peer offers or answers could change what Chrome sends.

## Decision

1. **Opt-in configuration** (RtcConfig, all off by default, so a default peer's SDP and behaviour are unchanged): enable_fec(Option<FecMechanism>) with FecMechanism::{FlexFec, Ulpfec} (#[non_exhaustive]), set_fec_protection(min, max) (protection factor bounds in FEC packets per 256 media packets, default 0..=128), enable_ccfb, enable_rtcp_xr, enable_tmmbr. Peer::request_max_bitrate(mid, Option<u64>) sends TMMBR. 2. **SDP.** On video lines without simulcast: FlexFEC is flexfec-03/90000 (PT 115, fmtp repair-window=10000000, transport-cc feedback) with a=ssrc-group:FEC-FR <media> <fec> and the…

## Consequences

- Additive public API: FecMechanism, five RtcConfig methods, Peer::request_max_bitrate; akio-rtp gains RecvStream::receive_recovered and FrameAssembler::skip (Internal tier). Default configurations produce the same SDP as before; tools/interop/webrtc/browser.sh and run.sh pass unchanged. - Chrome 157 (with the field trials above): FlexFEC and ULPFEC both ways (with one RTP packet in 20 dropped each way and NACK removed, Chrome decodes 381–392 of 400 frames instead of 8, and the server rebuilds 50–55 packets from Chrome's FEC), RFC 8888 both ways, XR DLRR RTT, TMMBR (Chrome's send rate 136…
