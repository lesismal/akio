---
id: D163
title: 'ADR-203: RSA encryption with OAEP in akio-crypto'
status: accepted
owner: lesismal
refs:
    - docs/adr/203-rsa-oaep.md
created_at: "2026-11-30T06:34:05+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:30+08:00"
updated_by: lesismal
---

## Context

akit's MySQL client (its I179) authenticates with caching_sha2_password and sha256_password. Without TLS or a Unix socket, their full authentication sends the password, XORed with the scramble, encrypted with the server's RSA public key under OAEP: OpenSSL's RSA_PKCS1_OAEP_PADDING, which is SHA-1 with MGF1-SHA-1 (a client may use SHA-256 against MySQL 8.0.5 on). The key is a PEM PUBLIC KEY (SPKI) the server sends or the config names. fit does this with Go's rsa.EncryptOAEP(sha1.New(), ...). akio-crypto's RSA only signed and verified.

## Decision

- rsa::PublicKey::encrypt_oaep(hash, msg, label): RSAES-OAEP (RFC 8017 §7.1.1), with hash for the label's digest and for MGF1 (the same hash, as Go's EncryptOAEP and OpenSSL's defaults), a seed from akio-crypto's random source. Any HashAlg (SHA-1, SHA-224, SHA-256, SHA-384, SHA-512). max_oaep_len(hash) gives the longest message: k - 2·hLen - 2. A longer one is Error::InvalidLength. - rsa::PrivateKey::decrypt_oaep(hash, ciphertext, label): RFC 8017 §7.1.2. akio-crypto already has private-key operations (CRT, blinding, the result checked against the public key), so decryption is public API too,…

## Consequences

- akit's MySQL client can run the full caching_sha2_password and sha256_password authentication over plain TCP once it moves its akio pin, and drop its refusal. - akio-crypto's RSA now encrypts and decrypts, so its module docs, README and the HashAlg::Sha1 doc say so; SHA-1 is still not offered for signing. - No benchmark: one public-key operation per MySQL full authentication (one modular exponentiation by e, as one signature verification costs, measured in the README).
