---
id: D038
title: 'ADR-038: Certificate revocation: CRLs, OCSP and stapled-response validation'
status: accepted
owner: lesismal
refs:
    - docs/adr/038-x509-revocation.md
created_at: "2026-11-18T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:24+08:00"
updated_by: lesismal
---

## Context

akio-x509 built and validated chains but had no revocation at all, and akio-tls stapled OCSP responses on servers and handed the client the raw bytes with "not verified" in the docs. A client could not tell a revoked certificate from a good one without bringing its own ASN.1 and signature code, and a server could not refuse revoked client certificates.

## Decision

1. **akio-x509 CRLs** (RFC 5280 section 5): Crl parses v1/v2 CRLs strictly (signature algorithm match, critical DEFAULT FALSE omitted, no duplicate extensions, at most one "akio" flag in an issuingDistributionPoint), with cRLNumber, deltaCRLIndicator, issuingDistributionPoint (fullName, onlyUser/onlyCA/onlySomeReasons/indirect/attribute), authorityKeyIdentifier, and per entry reasonCode, invalidityDate and holdInstructionCode. Entries are sorted by serial for a binary search. An unknown critical CRL or entry extension (certificateIssuer of indirect CRLs included) makes the CRL unusable for…

## Consequences

- Clients can refuse revoked servers with nothing but configuration, and servers can refuse revoked client certificates. Tests: OpenSSL-made CRLs (complete, delta on base 1, IDP onlyUser with a fullName, a root CRL) and OCSP responses (delegated responder, by the CA, byKey, SHA-256 CertID, no nextUpdate, nonce, revoked, certificateHold, unknown, two single responses, no OCSPSigning EKU, a responder certified by another CA, signer not included), with expiry and skew on both edges, corrupted signatures and every truncation (akio-x509/tests/revocation.rs, fixtures from…
