---
id: D046
title: 'ADR-046: Certificate policies, indirect CRLs, Ed448, X448 and DSA verification'
status: accepted
owner: lesismal
refs:
    - docs/adr/046-x509-policies-indirect-crls-ed448-dsa.md
created_at: "2026-11-19T10:34:52+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:24+08:00"
updated_by: lesismal
---

## Context

akio-x509's README listed what RFC 5280 path validation it did not do: certificate policies, indirect CRLs and CRLs signed by another key of the CA, signed OCSP requests, fetching anything over the network, Ed448 and DSA. Policies matter to government and enterprise PKIs (and to anyone validating against NIST PKITS); indirect CRLs and separate CRL-signing keys are how such PKIs publish revocation; Ed448 is the other EdDSA curve of RFC 8032 / RFC 8410 and TLS 1.3 (ed448, group x448); DSA certificates still exist in legacy PKIs and in PKITS.

## Decision

1. **akio-crypto** (internal tier; enums are #[non_exhaustive]): - hash::{Shake128, Shake256} (FIPS 202): a Keccak-f[1600] sponge with update and squeeze (extendable output, not the Hash trait). - ed448 (RFC 8032 §5.2, pure Ed448, empty context): SigningKey::{from_seed, generate, seed, verifying_key, sign}, VerifyingKey::{from_bytes, as_bytes, is_weak, verify}. Verification is strict like ed25519 (canonical S, unused key bits zero, cofactorless equation compared on the encoding of R). - x448 (RFC 7748): x448(), PrivateKey::{generate, from_bytes, to_bytes, public_key, diffie_hellman} (rejects…

## Consequences

- The default verifier rejects paths whose policyConstraints require an explicit policy that is absent (RFC behaviour; Web PKI chains do not carry such constraints). Certificates with a malformed policy extension no longer parse. - With CRLs configured, revocation is checked after a path is found instead of during the search: a revoked intermediate still makes the search try another path. Errors on a path rank as before. - RevokedCertificate, DistributionPoint and IssuingDistributionPoint gain a public field each (struct literals need it); pkey/rsa enums gain variants (they are…
