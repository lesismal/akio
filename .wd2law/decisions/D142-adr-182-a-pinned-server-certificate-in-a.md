---
id: D142
title: 'ADR-182: A pinned server certificate in akio-tls''s client'
status: accepted
owner: lesismal
refs:
    - docs/adr/182-pinned-server-certificate.md
created_at: "2026-11-27T04:57:56+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:29+08:00"
updated_by: lesismal
---

## Context

fit's tunnel and LLM mesh check a hub's (or a listener's) self-signed certificate by its SHA-256 in place of a chain and a name (certpin.Pinned: Go's VerifyPeerCertificate under InsecureSkipVerify), during the handshake: a certificate that does not match fails it. akio-tls's client verified the chain and the name against roots, or nothing at all (insecure_skip_verify, which still checks the server's handshake signature with the leaf's key). akit therefore let the handshake complete under insecure_skip_verify, polled tls_info from a timer until it had, and compared the leaf with the pin before…

## Decision

1. **ClientConfigBuilder::pin_sha256(Vec<[u8; 32]>)**: the SHA-256 of the server's leaf certificate (its DER) must be one of the pins. The digest is compared with every pin in constant time (akio_crypto::ct_eq, no early exit over the list), so the time taken does not tell how close a certificate came to a pin, nor which pin matched. 2. **The pin replaces chain, name and date checks**, as Go's VerifyPeerCertificate with InsecureSkipVerify does: neither the roots nor the server name (still sent as SNI) nor the validity period is looked at, and OCSP and CRL policies are not applied. A mismatch…

## Consequences

- akit's tunnel TLS and QUIC links and the LLM mesh's wss:// links give their pin to the client configuration and start the link at once; its when_handshaken poll goes. - Cost: one SHA-256 of the leaf per full handshake of a pinned configuration; nothing otherwise. Resumed sessions are not checked again (their tickets come from a pinned handshake of the same configuration, whose session cache is its own). - Tests: akio-tls pinned_server_certificate (TLS 1.3 and 1.2: no roots and any name, one of several pins, an expired certificate, a mismatch even with insecure_skip_verify and with roots…
