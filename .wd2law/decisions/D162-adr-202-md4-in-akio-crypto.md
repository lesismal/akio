---
id: D162
title: 'ADR-202: MD4 in akio-crypto'
status: accepted
owner: lesismal
refs:
    - docs/adr/202-md4.md
created_at: "2026-11-30T06:49:22+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:30+08:00"
updated_by: lesismal
---

## Context

akit's SQL Server connector (its I206b) logs in with Windows accounts by NTLMv2, as fit's does. NTLMv2's key starts from the NT hash, MD4 of the password in UTF-16LE (MS-NLMP, NTOWFv2). akit writes no cryptography of its own (its rule 21): what it needs is akio-crypto's. akio-crypto had MD5, not MD4.

## Decision

akio_crypto::hash::Md4, RFC 1320, beside Md5 and shaped as it is: new, update, finalize, digest and the Hash trait (block 64, output 16), so Hmac<Md4> works too. Portable Rust; checked against RFC 1320's vectors.

## Consequences

- akit's NTLM uses akio's MD4 and keeps none of its own. - MD4 is broken; the docs say it is here for NTLM only, as MD5's say why it is.
