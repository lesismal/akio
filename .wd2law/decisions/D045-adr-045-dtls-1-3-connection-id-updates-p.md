---
id: D045
title: 'ADR-045: DTLS 1.3 connection ID updates, post-handshake client authentication and early data in akio-dtls'
status: accepted
owner: lesismal
refs:
    - docs/adr/045-dtls13-cid-updates-pha-early-data.md
    - ADR-013
    - ADR-021
created_at: "2026-11-19T09:54:13+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:24+08:00"
updated_by: lesismal
---

## Context

ADR-021 brought DTLS 1.3 (RFC 9147), connection IDs (RFC 9146 for DTLS 1.2, the CID in the DTLS 1.3 unified header), PSKs and resumption to akio-dtls, and listed as not done: DTLS 1.3 0-RTT, NewConnectionId / RequestConnectionId, post-handshake client authentication, non-ECDHE certificate key exchanges and CBC suites. akio-dtls is an Internal-tier crate (docs/api-stability.md); akio-webrtc is its only user in the workspace and keeps DTLS 1.2 (ADR-021 §2), so none of this changes WebRTC.

## Decision

1. **Post-handshake flights are queued.** The DTLS 1.3 machine sends one flight at a time (RFC 9147 §7 reliability: ACKs, partial retransmission). NewSessionTicket and KeyUpdate used ad-hoc "after the current flight" flags; they and the new messages now go through one queue of post-handshake flights (at most 32), each built when it starts, so message sequence numbers stay in order and each uses the keys current at that time (the post-handshake Finished depends on the client application traffic secret, which a KeyUpdate changes). A KeyUpdate requested while one is queued or in flight is merged…

## Consequences

- Interop (tools/interop/dtls/dtls13.sh, the image of tools/interop/dtls/Dockerfile now builds wolfSSL with --enable-earlydata --enable-postauth): wolfSSL 5.8.4 client -r -0 has its early data accepted by our server (cookies on and off); our client's early data is accepted and read by wolfSSL's server (-r -0 -J n) and rejected after its default HelloRetryRequest cookie, the connection still resumed; post-handshake authentication both ways (wolfSSL server -Q verifies our Certificate, CertificateVerify and Finished; wolfSSL client -Q answers our request with its certificate). Neither OpenSSL…
