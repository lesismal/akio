---
id: D139
title: 'ADR-179: Argon2id in akio-crypto, its lanes on scoped threads'
status: accepted
owner: lesismal
refs:
    - docs/adr/179-argon2id.md
created_at: "2026-11-26T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:29+08:00"
updated_by: lesismal
---

## Context

akit is to open and write fit's encrypted store (fitstore), whose key is derived from a password with Argon2id (RFC 9106) at the time, memory and lanes its header names: fit writes 3 passes over 64 MiB in 4 lanes and reads up to 16 passes and 1 GiB. akio-crypto had HKDF, PBKDF2 and bcrypt, no Argon2 and no BLAKE2b, on which Argon2 is built. Argon2 is the first function of the crate that takes memory and time a caller chooses by the megabyte and the second, and whose lanes are meant to run in parallel; the crate's other functions take microseconds and no allocation worth mentioning.

## Decision

1. **hash::Blake2b** (RFC 7693): a digest of 1 to 64 bytes and a key of up to 64 chosen when it is made (new, new_keyed, update, finalize_into, one-shot digest), and **hash::Blake2b512** behind the Hash trait (HMAC, HKDF). Portable Rust, constant time by construction. 2. **kdf::argon2id(password, salt, time, memory_kib, lanes: u8, out)**: Argon2id version 0x13 with no secret and no associated data, as Go's argon2.IDKey. RFC 9106's bounds are checked first and are errors, never panics: a salt under 8 bytes, an output under 4 bytes or an input over u32::MAX bytes are Error::InvalidLength; time…

## Consequences

- akit derives a store's key in one call on its control thread, as fit does, and reads fit's stores. Tests: RFC 9106's Argon2id vector (with a secret and associated data, through the crate-private form that takes them), Go's IDKey for eight settings, fit's among them (tests/data/go_x_crypto.txt, printed by go_x_crypto.go from golang.org/x/crypto v0.58.0), RFC 7693 and Go's BLAKE2b for 100 lengths and keys, and the bounds. - akio-crypto starts threads for the first time, for one call and scoped to it: no thread outlives argon2id, and a host that refuses threads gets the same result on one. -…
