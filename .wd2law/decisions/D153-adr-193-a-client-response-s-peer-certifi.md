---
id: D153
title: 'ADR-193: A client response''s peer certificate chain, and the certificate a client refused'
status: accepted
owner: lesismal
refs:
    - docs/adr/193-client-peer-certificates.md
    - ADR-109
created_at: "2026-11-29T16:01:34+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:29+08:00"
updated_by: lesismal
---

## Context

fit's cluster manager checks a member's certificate itself on every handshake (Go's VerifyConnection), against a pin, the member's CAs or the system's, and keeps the certificate whatever comes of it: a refused one is shown to a person with its fingerprint so it can be pinned, and the overview shows each member's certificate. akio's HTTP client gave a response without the chain its connection's handshake verified, and akio-tls's client failed the handshake on a certificate it refused and dropped the chain: the request failed with Io or Closed, so a certificate refused could not be told from a…

## Decision

1. **akio-tls keeps the chain it refuses.** When the server's certificate fails verification (no pin matches, the chain does not verify against the roots, the stapled OCSP response does not satisfy the ocsp_policy), the client keeps the chain as the server sent it, why (Refusal::{PinMismatch, Untrusted, Revocation}), the alert it sent and the message, as a RefusedCertificate. akio_tls::refused_certificate(&ConnInner) returns it once the handshake failed (from on_close); None on a server, before the handshake fails and when it failed for another reason. RefusedCertificate is an Error, so it…

## Consequences

- akit's cluster transport reads each call's certificate from its response, and a refused one from the error, and drops its probe connection. - Cost: on a TLS connection, one Arc clone per response (none in the clear after the first); ClientResponse and ResponseHead grow by 16 bytes; the refusal check runs only on a request that failed on a connection that received nothing. The TLS client keeps a None word more until something is refused. No change on the server side.
