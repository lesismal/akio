# ADR-203: RSA encryption with OAEP in akio-crypto

English | [简体中文](203-rsa-oaep.zh-CN.md)

Status: accepted (2026-11-30). akit's A329.

## Context

akit's MySQL client (its I179) authenticates with `caching_sha2_password` and
`sha256_password`. Without TLS or a Unix socket, their full authentication sends the password,
XORed with the scramble, encrypted with the server's RSA public key under OAEP: OpenSSL's
`RSA_PKCS1_OAEP_PADDING`, which is SHA-1 with MGF1-SHA-1 (a client may use SHA-256 against
MySQL 8.0.5 on). The key is a PEM `PUBLIC KEY` (SPKI) the server sends or the config names.
fit does this with Go's `rsa.EncryptOAEP(sha1.New(), ...)`. akio-crypto's RSA only signed and
verified.

## Decision

- `rsa::PublicKey::encrypt_oaep(hash, msg, label)`: RSAES-OAEP (RFC 8017 §7.1.1), with `hash`
  for the label's digest and for MGF1 (the same hash, as Go's `EncryptOAEP` and OpenSSL's
  defaults), a seed from akio-crypto's random source. Any `HashAlg` (SHA-1, SHA-224, SHA-256,
  SHA-384, SHA-512). `max_oaep_len(hash)` gives the longest message: `k - 2·hLen - 2`.
  A longer one is `Error::InvalidLength`.
- `rsa::PrivateKey::decrypt_oaep(hash, ciphertext, label)`: RFC 8017 §7.1.2. akio-crypto already
  has private-key operations (CRT, blinding, the result checked against the public key), so
  decryption is public API too, not only a test helper. Every failure is
  `Error::Verification`. The padding check (the leading zero byte, the label's digest, the
  zeros before `0x01`) runs in constant time over the whole block and decides once, so a
  timing or an error does not say which check failed (Manger's attack). The ciphertext's length
  and its range below `n` are checked first, on public data.
- `rsa::PublicKey::from_spki_der` (an `rsaEncryption` key; one restricted to RSASSA-PSS is
  `Error::Unsupported`) and `from_pem`, which takes the first `PUBLIC KEY` (SPKI) or
  `RSA PUBLIC KEY` (PKCS#1) block and skips any text around it. Both go through
  `pkey::PublicKey::from_spki_der` and `pem`, which already read these.
- Encryption raises the encoded block, which starts with `0x00` and so is below `n`, to `e` with
  the public exponentiation; its time depends on `n` and `e` only, as for verification.

MGF1 over a hash other than the OAEP hash (Go's `EncryptOAEPWithOptions`' `MGFHash`) is not
offered: nothing asks for it.

## Consequences

- akit's MySQL client can run the full `caching_sha2_password` and `sha256_password`
  authentication over plain TCP once it moves its akio pin, and drop its refusal.
- akio-crypto's RSA now encrypts and decrypts, so its module docs, README and the
  `HashAlg::Sha1` doc say so; SHA-1 is still not offered for signing.
- No benchmark: one public-key operation per MySQL full authentication (one modular
  exponentiation by `e`, as one signature verification costs, measured in the README).

## Verification

- Go: `tests/data/go_rsa_oaep.go` prints 48 ciphertexts from Go 1.27's `rsa.EncryptOAEP` with a
  fixed seed (2048, 3072 and 4096-bit keys; SHA-1, SHA-256, SHA-384, SHA-512; empty and
  non-empty labels; empty, short and the longest messages). Given the same seed, akio-crypto's
  ciphertext is the same byte for byte, and decrypts back (`rsa::tests::oaep_matches_go`).
- Wycheproof `rsa_oaep_2048_sha1_mgf1sha1`, `rsa_oaep_2048_sha256_mgf1sha256` and the
  same-hash groups of 2048 to 4096 bits of `rsa_oaep_misc` (SHA-1 to SHA-512): every valid
  vector decrypts to its message, every invalid one fails with `Error::Verification`, and each
  message encrypts and decrypts back (`tests/pk_kat.rs`).
- Unit tests: a wrong label or hash, a short or altered ciphertext, the modulus as ciphertext,
  empty and longest messages, a message one byte too long; keys from SPKI and PKCS#1 PEM, a
  PSS-restricted key and an Ed25519 key refused.
- `tools/ct-dudect`'s `rsa2048-oaep-decrypt-check` times decryptions failing at the label's
  digest against ones failing at the leading byte: max `|t|` 1.31 over 93k measurements in 60 s
  on an Apple M-series Mac (`rsa2048-sign-msg` 1.60 in the same run; 4.5 is a leak).
