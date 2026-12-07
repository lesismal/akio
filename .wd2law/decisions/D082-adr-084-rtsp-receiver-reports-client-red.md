---
id: D082
title: 'ADR-084: RTSP receiver reports, client redirects, lookups on reconnect; HLS keyframe requests'
status: accepted
owner: lesismal
refs:
    - docs/adr/084-rtsp-receiver-reports-redirects-lookups.md
    - ADR-010
    - ADR-075
    - ADR-080
created_at: "2026-11-22T14:26:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:26+08:00"
updated_by: lesismal
---

## Context

After ADR-075 the RTSP chapter of the book still listed, among what is not supported:

## Decision

1. **Receiver reports from the Recorder.** The ingest shared by the server's RECORD sessions and the client's pull keeps, per media, what RFC 3550 appendix A counts (rtp::Reception, crate-internal): the source's SSRC, the extended highest sequence number (cycles counted, a jump of 3000 or more ignored unless the next packet follows it, which restarts the count, as A.1's probation does; late and duplicate packets counted), the packets expected and received at the previous report (for the fraction lost), the interarrival jitter (A.8, integer form, arrival times on the track's RTP clock), and…

## Consequences

- Public API (additive, api/akio-media.txt): RtspConfig::receiver_report_interval, RtspClientConfig::receiver_report_interval (and the re-export of the latter). - Behaviour changes: RECORD sessions and pulls send receiver reports by default (5 s); a 3xx with a Location is followed instead of failing the client; a reconnecting RTSP client finds a server whose name moved, and a name that stops resolving no longer ends a reconnecting client; HLS asks WebRTC publishers for a keyframe when a segment runs long. - Tests: rtp::Reception (losses and the fraction since the last block, a sequence wrap,…
