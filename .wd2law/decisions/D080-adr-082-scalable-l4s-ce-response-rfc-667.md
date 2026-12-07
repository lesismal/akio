---
id: D080
title: 'ADR-082: Scalable (L4S) CE response, RFC 6679 signalling, ECN over relays, latching the DTLS handshake, and DTLS-SRTP MKIs'
status: accepted
owner: lesismal
refs:
    - docs/adr/082-webrtc-l4s-rfc6679-dtls-latching-mki.md
    - ADR-072
    - ADR-076
    - ADR-077
    - ADR-083
    - ADR-086
created_at: "2026-11-22T13:22:50+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:26+08:00"
updated_by: lesismal
---

## Context

ADR-077 made RTP ECN-capable and added latching for media without ICE. It left these open:

## Decision

### 1. Scalable response to CE (akio_rtp::EcnResponse, BandwidthEstimator)

## Consequences

- **Defaults** are unchanged. With ECN marking on, offers carry the RFC 6679 attributes. Chrome ignores them, and so do remotes that do not know them. - **Tests:** - akio-rtp: the estimator through a simulated L4S queue (scalable vs classic vs no ECN, 2 and 10 Mbps, where the CE fraction falls as the rate grows); the counter path; feedback and summary round trips; receiver counting with wrap, loss, duplicates and late arrivals. - akio-webrtc simulated network: ECT(1) through a 6 Mbps step-marking queue at 82 % of the link with a 1.3 ms queue, against 1.36 Mbps for ECT(0); RFC 6679…
