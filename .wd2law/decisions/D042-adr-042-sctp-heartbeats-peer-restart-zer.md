---
id: D042
title: 'ADR-042: SCTP HEARTBEATs, peer restart, zero checksum and incoming reset requests'
status: accepted
owner: lesismal
refs:
    - docs/adr/042-sctp-heartbeat-restart-zero-checksum.md
created_at: "2026-11-19T00:59:06+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:24+08:00"
updated_by: lesismal
---

## Context

akio-sctp, the data channel layer of the in-house WebRTC stack, answered HEARTBEATs but never sent any, so an idle association neither measured its RTT nor noticed a peer that had gone away: without data in flight no timer ran, and the association stayed "up" until DTLS or ICE gave up. An INIT arriving on a live association was ignored, so a peer that restarted its SCTP stack (RFC 9260 §5.2.2) could never get back in. Every packet carried a CRC-32C although DTLS already authenticates it; RFC 9653 lets both ends agree to send a zero checksum instead, and dcSCTP (Chrome) and pion/sctp implement…

## Decision

1. **HEARTBEATs** (RFC 9260 §8.3, Config::heartbeat_interval, default 30 s, None turns them off). Once established, an association with no DATA in flight for HB.interval + RTO sends a HEARTBEAT whose 12-byte Heartbeat Information is a sequence number and our tag; with data in flight T3-rtx watches the path and the timer just rearms. A matching HEARTBEAT ACK is an RTT measurement (SRTT / RTTVAR / RTO as for DATA, Association::rtt) and clears the error count. A HEARTBEAT unanswered within the RTO counts one error, doubles the RTO and is followed by the next HEARTBEAT at once; the error count is…

## Consequences

- Public API (akio-sctp, Internal tier): Config::{heartbeat_interval, zero_checksum} with builders, Association::{rtt, zero_checksum}, Event::Restarted; Event is now #[non_exhaustive] (a match needs a wildcard arm; akio-webrtc already had one). akio-webrtc is unchanged and gets the new defaults; its webrtc-interop example takes AKIO_INTEROP_BIND for the client's local address. - Cookies are 49 bytes instead of 37; cookies from before this change no longer verify (they live for one handshake). - Tests: HEARTBEAT RTT on an idle link, failure of an idle association after its peer vanished…
