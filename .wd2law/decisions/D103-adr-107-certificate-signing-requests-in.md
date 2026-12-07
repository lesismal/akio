---
id: D103
title: 'ADR-107: Certificate signing requests in akio-x509'
status: accepted
owner: lesismal
refs:
    - docs/adr/107-x509-certificate-requests.md
created_at: "2026-11-23T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:27+08:00"
updated_by: lesismal
---

## Context

akit, the gateway built on akio, issues certificates over ACME (RFC 8555) with a client of its own, as fit does over Go's x/crypto/acme. Finalizing an order sends a PKCS#10 certificate signing request (RFC 2986) for the order's names, signed by the certificate's key (akit's request A6). akio-x509 generated certificates, CRLs and OCSP responses but not requests, and a gateway should not carry its own ASN.1 for one. JWS signatures, the other half of A6, need nothing new: PrivateKey::sign with SignatureAlgorithm already gives ES256/384/512, EdDSA and RS256 in the raw forms JWS uses.

## Decision

- **CsrParams** (subject, subjectAltNames, extKeyUsage, further extensions) with CsrParams::new(names) (the first DNS name as the common name, as CertificateParams::new does) and sign(&PrivateKey) -> CertificateRequest, signed with the key's default algorithm. Requested extensions go in one extensionRequest attribute; subjectAltName is critical when the subject is empty (RFC 5280 §4.2.1.6). - **CertificateRequest**, parsed strictly from DER or PEM (CERTIFICATE REQUEST, and the legacy NEW CERTIFICATE REQUEST label), with the subject, public key, signature algorithm, requested extensions and…

## Consequences

ACME clients (akit's, or an application's) and test CAs can make and check requests with no new dependency. Additive API; no change to certificate parsing or verification.
