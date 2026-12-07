---
id: D040
title: 'ADR-040: SRTP MKIs, key derivation rates, more profiles, header extension encryption and cryptex'
status: accepted
owner: lesismal
refs:
    - docs/adr/040-srtp-mki-cryptex.md
created_at: "2026-11-19T01:41:08+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:24+08:00"
updated_by: lesismal
---

## Context

akio-srtp covered what WebRTC negotiates today: the four DTLS-SRTP profiles (AES-128-CM-HMAC-SHA1-80/32, AEAD-AES-128/256-GCM), one master key per context, key derivation rate 0, and headers always in the clear. Its README listed what was missing: Master Key Identifiers (MKIs) and re-keying, non-zero key derivation rates, the NULL cipher, the AES-192/256-CM profiles (RFC 6188), encrypted header extensions (RFC 6904) and cryptex (RFC 9335). akio-dtls parsed the srtp_mki field of use_srtp but refused a non-empty one.

## Decision

1. **Profiles.** Profile gains Aes192CmHmacSha1_80/32, Aes256CmHmacSha1_80/32 (RFC 6188: 24/32-byte master keys, 14-byte salts, 160-bit HMAC-SHA1 keys, the AES-192/256 CM PRF) and NullHmacSha1_80/32 (RFC 5764 0x0005 / 0x0006: no encryption, a 16-byte master key and 14-byte salt for the key derivation, SRTCP sent with the E flag clear, as libsrtp). Profile becomes #[non_exhaustive]; Profile::ALL lists all ten (the four WebRTC ones first, in the old order). The RFC 6188 profiles have no DTLS-SRTP code point, so Profile::id now returns Option<u16> (breaking, internal tier); name gives the…

## Consequences

- Breaking for akio-srtp users (internal tier): Profile::id returns Option<u16>, Profile and Profile::ALL grow. akio-webrtc only uses from_id and is unaffected. - One Context can now outlive a DTLS re-handshake: add the new key under its MKI, switch sending, remove the old one once its packets have drained.
