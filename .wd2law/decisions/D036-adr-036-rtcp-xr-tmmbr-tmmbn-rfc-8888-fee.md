---
id: D036
title: 'ADR-036: RTCP XR, TMMBR / TMMBN, RFC 8888 feedback and FEC in akio-rtp'
status: accepted
owner: lesismal
refs:
    - docs/adr/036-rtp-xr-tmmbr-ccfb-fec.md
created_at: "2026-11-18T22:36:42+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:24+08:00"
updated_by: lesismal
---

## Context

akio-rtp (the media layer of the in-house WebRTC stack) listed as not implemented: RTCP extended reports (RFC 3611), TMMBR / TMMBN (RFC 5104), RTP congestion control feedback (RFC 8888) and forward error correction (ULPFEC, FlexFEC). Each of them is a wire format plus a piece of state; none needs I/O, so all of them fit the crate's sans-io shape. akio-rtp is an Internal-tier crate (docs/api-stability.md): its API may change, but changes are recorded.

## Decision

1. **RTCP.** Rtcp gains ExtendedReport { ssrc, blocks: Vec<XrBlock> } (PT 207), Tmmbr / Tmmbn { sender_ssrc, entries: Vec<TmmbItem> } (205/3, 205/4; the media SSRC field is written 0 and ignored) and CongestionControl(CcfbFeedback) (205/11). XrBlock covers every RFC 3611 block: loss and duplicate RLE (raw chunks, trailing null chunk dropped), packet receipt times, receiver reference time, DLRR, statistics summary (flags as Options; ToH 3 is treated as not reported) and VoIP metrics (raw fields), with XrBlock::Unknown for other types. Parsing stays strict about lengths and never panics;…

## Consequences

- Additive except for the Rtcp enum, which gains four variants (it is not #[non_exhaustive]; in-tree matches already had wildcard arms). Packets that used to parse as Rtcp::Unknown (PT 207, RTPFB 3 / 4 / 11) now parse into the new variants, and malformed ones of these types are now errors. - No new dependencies; everything stays #![forbid(unsafe_code)].
