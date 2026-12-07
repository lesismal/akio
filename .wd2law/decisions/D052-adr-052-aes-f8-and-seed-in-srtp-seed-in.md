---
id: D052
title: 'ADR-052: AES-f8 and SEED in SRTP, SEED in akio-crypto'
status: accepted
owner: lesismal
refs:
    - docs/adr/052-srtp-f8-seed.md
    - ADR-040
created_at: "2026-11-20T12:53:38+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:25+08:00"
updated_by: lesismal
---

## Context

After ADR-040, the akio-srtp README still listed two transforms as not implemented:

## Decision

1. **SEED in akio-crypto** (akio_crypto::seed): Seed (RFC 4269; new, from_slice, encrypt_block/decrypt_block, encrypt_blocks/decrypt_blocks, apply_ctr with a 128-bit counter), SeedGcm (SP 800-38D: 96-bit nonces, 16-byte tags or truncated to 15-12, 8 or 4 bytes; the portable constant-time GHASH of gcm; the tag is checked before anything is decrypted) and SeedCcm (RFC 3610: 7- to 13-byte nonces, even tags of 4 to 16 bytes; the output is zeroed when the tag does not verify). The CCM construction is generic inside the crate and also checked with AES against RFC 3610.

## Consequences

- Profile and Profile::ALL grow again (internal tier; Profile is #[non_exhaustive]). is_aead covers SEED-CCM and SEED-GCM, which also changes what rtcp_tag_len returns for them (their own tag length, not 16). Existing profiles behave exactly as before. - SEED is software-only and an order of magnitude slower than AES with instructions; SEED-CCM in particular, whose CBC-MAC runs one block at a time. Fine for SIP/VoIP rates, not for bulk. - akio-crypto gains a second block cipher and its first CCM; the CCM code is generic and could serve AES-CCM if a protocol needs it.
