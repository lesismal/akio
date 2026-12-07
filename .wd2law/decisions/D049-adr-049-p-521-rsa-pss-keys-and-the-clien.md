---
id: D049
title: 'ADR-049: P-521, RSA-PSS keys and the client''s OCSP response in TLS 1.3'
status: accepted
owner: lesismal
refs:
    - docs/adr/049-p521-rsa-pss-keys-client-ocsp.md
    - ADR-038
created_at: "2026-11-19T16:26:24+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:24+08:00"
updated_by: lesismal
---

## Context

akio-tls's README listed, among what it did not implement: RSA-PSS keys, P-521, a client's OCSP response in TLS 1.3 client authentication and status_request_v2. akio-crypto had ECDH and ECDSA on P-256 and P-384 only, and RSA keys only as rsaEncryption (RSASSA-PSS signatures with such keys, the TLS 1.3 rsa_pss_rsae_* schemes, were supported). Certificates whose key is an id-RSASSA-PSS key (RFC 4055, OpenSSL's genpkey -algorithm RSA-PSS) and P-521 certificates did not parse, and peers offering only secp521r1 or the rsa_pss_pss_* schemes could not connect. RFC 8446 section 4.4.2.1 also lets a…

## Decision

1. **akio-crypto, P-521** (internal tier): a new p521 module with the API of p256 / p384 (SecretKey, PublicKey, Signature, SCALAR_LEN = 66; SHA-512 by default, any Hash for prehashing, RFC 6979 nonces with bits2int over the leftmost 521 bits, DER and 132-byte fixed-width signatures, compressed and uncompressed SEC1 points, validated). It is its own code, not the generic ec module, which assumes a scalar of 8·L bytes and proves the absence of exceptional cases from n being close to 2^(64L); P-521 sits in nine 64-bit limbs with 55 bits to spare. Instead: - the base field GF(2⁵²¹ - 1) in nine…

## Consequences

- pkey::PublicKey, pkey::PrivateKey gain variants (non-exhaustive enums); pkey::PssParams, p521, der::oid::SECP521R1, ServerConfigBuilder::client_ocsp_policy and ClientConfigBuilder::client_cert_ocsp_response are new. Code matching PublicKey::Rsa to mean "an RSA key" should also match RsaPss. - Default ClientHellos list one more group (2 bytes); servers with only secp521r1 or only the rsa_pss_pss_* schemes now connect. Nothing else in a default handshake changes: the first key share stays X25519, the scheme preferred for each existing key type is unchanged. - P-521 performance (pk_bench 521,…
