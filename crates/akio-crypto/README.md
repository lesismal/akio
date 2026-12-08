# akio-crypto

[中文](README.zh-CN.md)

Dependency-free cryptographic primitives for the [`akio`](https://github.com/lesismal/akio)
crates, in Rust on `std` only (`#![deny(unsafe_code)]`; the exceptions are twelve small modules
that drive CPU instructions, detected at run time, and `fill`, the AEAD output buffer that lets
the TLS record layer seal and open straight into a vector's spare capacity; the OS random
syscall lives in `akio-sys`).

| Hardware path (run-time detection, constant-time portable fallback) | x86_64 | aarch64 |
|---|---|---|
| AES block cipher, CTR (8 blocks in flight) | AES-NI | ARMv8 AES |
| AES-GCM (GHASH fused with CTR) | VAES + VPCLMULQDQ + AVX-512 (16 blocks per reduction, masked tails), else VAES + VPCLMULQDQ + AVX2 (16, the tail through a stack buffer), else PCLMULQDQ + AES-NI (8) | PMULL + ARMv8 AES |
| SHA-1, SHA-256 | SHA-NI | ARMv8 SHA1/SHA2 |
| CRC-32, CRC-32C | VPCLMULQDQ + AVX-512 or PCLMULQDQ folding, SSE4.2 `crc32` | ARMv8 CRC32 |
| ChaCha20 (`chacha::hw`, `chacha::hw::avx512`) | AVX-512 inline assembly (`vprold`; 16 blocks per iteration, 8 or 4 for the rest, the 4 one row per register; a partial last group under byte masks), else AVX2 (8 blocks) | portable 4-block lanes, vectorized by the compiler |
| Poly1305 (`chacha::hw::ifma`, `chacha::hw`) | AVX-512 IFMA inline assembly (8 blocks per step, runs of 256 bytes and more), else AVX2 (4 blocks per step in radix 2²⁶, runs of 512 bytes and more), else radix-2⁶⁴ scalar | radix-2⁶⁴ scalar |
| P-256 field and order arithmetic, X25519 ladder (`ec::hw`, `curve25519::hw`; `ec::hw_aarch64`, `curve25519::hw_aarch64`) | BMI2 + ADX inline assembly (`mulx`, `adcx`/`adox`) | inline assembly (`MUL`/`UMULH`, `ADDS`/`ADCS`, `CSEL`; every ARMv8.0 CPU), safegcd divsteps too |
| RSA exponentiation (`bignum::ifma`, `bignum::hw`) | AVX-512 IFMA (`vpmadd52luq`/`vpmadd52huq`) for the CRT halves of 2048- to 4096-bit keys and for the public operation (verification) of 2048- to 4096-bit moduli, else BMI2 + ADX inline assembly (Montgomery multiplication and squaring) | portable |

`AKIO_CRYPTO_PORTABLE=1` (read once) forces the portable code everywhere; the tests run every
known-answer vector with and without it. Under Miri nothing is detected.

| Module | What |
|---|---|
| `hash` | SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, MD4, MD5, BLAKE2b-512 (streaming and one-shot, `Hash` trait); BLAKE2b with any digest length up to 64 bytes, keyed or not (RFC 7693); SHA3-256, SHA3-512, SHAKE128, SHAKE256 (FIPS 202, `squeeze` any length) |
| `mac` | HMAC over any `Hash` (constant-time `verify`) |
| `kdf` | HKDF (RFC 5869), PBKDF2-HMAC (RFC 8018), Argon2id (RFC 9106, as Go's `argon2.IDKey`; memory allocated fallibly, lanes on scoped threads from 1 MiB per lane, compression vectorized and compiled for AVX2 on x86_64; ADR-179) |
| `crc` | CRC-32 (IEEE, as `crc32fast`), CRC-32C (Castagnoli): CPU instructions, else slicing-by-8 |
| `aes` | AES-128/192/256: AES-NI / ARMv8 AES when the CPU has them (detected at run time), else constant-time fixsliced software (no secret-indexed tables); ECB blocks, CTR, CBC (with PKCS #7 padding, for HLS `AES-128`) |
| `gcm` | AES-GCM: on VAES + VPCLMULQDQ + AVX-512 the whole message in one 512-bit call (16 blocks per iteration and reduction, the last partial group under byte masks), on VAES + VPCLMULQDQ + AVX2 the whole message too on 256-bit registers (the tail, the AAD and the length block through a zero-padded stack buffer: AVX2 has no byte masks), else PCLMULQDQ / PMULL GHASH fused with the AES-NI / ARMv8 CTR pass, else constant-time GHASH (BearSSL `ctmul64`); `encrypt_append` / `decrypt_append` (hidden, for the TLS record layer) write straight into a vector's spare capacity, without zero-filling it first |
| `seed` | SEED (RFC 4269) with CTR, CCM (RFC 3610) and GCM, for SRTP (RFC 5669; ADR-052): no tables, the S-boxes as the fixsliced AES's inversion circuit behind a field isomorphism plus affine maps, G bitsliced over sixteen words (sixteen blocks in flight for ECB / CTR / GCM, a one-word path for single blocks and CCM's CBC-MAC); no hardware path |
| `chacha` | ChaCha20 (16 / 8 / 4 blocks with AVX-512, 8 with AVX2, else 4-block lanes), Poly1305 (IFMA eight blocks per step, AVX2 four, else radix 2⁶⁴), ChaCha20-Poly1305 (RFC 8439; out-of-place `*_detached_from` and `*_append` for the TLS record layer), HChaCha20 and XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha, 24-byte nonces) |
| `base64` | standard / URL-safe, padded / unpadded, strict decoding |
| `rand` | `fill_random` (getrandom / getentropy / `/dev/urandom`), `ChaChaRng` |
| `ct_eq` | constant-time comparison |
| `x25519` | X25519 key agreement (RFC 7748), rejecting the all-zero shared secret |
| `mlkem768` | ML-KEM-768 key encapsulation (FIPS 203; ADR-245), for TLS 1.3's X25519MLKEM768: key generation from 64 random bytes or a seed, encapsulation with FIPS 203's modulus check, decapsulation with implicit rejection, FIPS 203's expanded key form; portable constant-time Rust (Barrett reduction with masked corrections, no division on secrets), NIST ACVP and Wycheproof vectors (`tests/mlkem_kat.rs`), checked byte for byte against RustCrypto's `ml-kem` (`tests/mlkem_compat.rs`) |
| `ed25519` | Ed25519 (RFC 8032): deterministic signing, strict verification (canonical `S`, `R` compared as encoded) |
| `x448`, `ed448` | X448 (RFC 7748) and Ed448 (RFC 8032, pure, empty context; strict verification like Ed25519), ADR-046: portable constant-time code on the generic seven-limb Montgomery field (fixed windows with masked table scans, the ladder's masked swaps), no assembly |
| `dsa` | DSA verification only (FIPS 186-4; 1024/160, 2048/224, 2048/256, 3072/256; keys checked once), for legacy certificates and CRLs |
| `p256`, `p384` | ECDH and ECDSA on NIST P-256 / P-384: RFC 6979 nonces, any `Hash` for prehashing, DER and fixed-width (P1363) signatures, validated SEC1 points (compressed and uncompressed) |
| `rsa` | RSA PKCS#1 v1.5 and PSS (MGF1) with SHA-256/384/512 (SHA-1 verification only), and OAEP encryption and decryption (SHA-1 to SHA-512, MGF1 of the same hash), 2048–8192-bit moduli; private keys use the CRT with blinding and a check of the result |
| `der`, `pem` | strict DER reader and writer (rejects BER), common OIDs, PEM (RFC 7468) |
| `p521` | ECDH and ECDSA on NIST P-521 (ADR-049), the same API with 66-byte scalars: SHA-512 by default, RFC 6979 nonces over 521 bits, 132-byte fixed-width signatures; portable Rust on its own Mersenne-prime field and complete formulas |
| `pkey` | `PrivateKey` / `PublicKey` over all of the above (DSA public keys only): PKCS#8 v1/v2, SEC1, PKCS#1, SubjectPublicKeyInfo, PEM, RSA keys as `rsaEncryption` or `id-RSASSA-PSS` with their `PssParams` restrictions (RFC 4055; ADR-049); `SignatureAlgorithm` as TLS and X.509 name them |

It replaces sha1, sha2, md-5, hmac, pbkdf2, aes, aes-gcm, ctr, crc32fast, base64 and getrandom
in `akio-kcp`, `akio-turn`, `akio-ws`, `akio-http`, `akio-media`, `akio-bittorrent` and
`akio-webrtc` (DEV-PLAN, "Long term: no third-party dependencies", wave A).

```rust
use akio_crypto::gcm::AesGcm;
use akio_crypto::hash::Sha256;
use akio_crypto::mac::Hmac;

let tag = Hmac::<Sha256>::mac(b"key", b"message");
let gcm = AesGcm::new(&[0u8; 16]).unwrap();
let sealed = gcm.encrypt(&[0u8; 12], b"aad", b"plaintext");
assert_eq!(gcm.decrypt(&[0u8; 12], b"aad", &sealed).unwrap(), b"plaintext");
# let _ = tag;
```

This is an implementation crate: its API follows the needs of the other `akio` crates and may
change in any release (internal tier, docs/api-stability.md). It is not a general-purpose
cryptography library (no key zeroization; assembly only for the wide AES-GCM kernel and CRC fold,
whose VAES / VPCLMULQDQ / AVX-512 intrinsics are newer than the MSRV, for the P-256 and
Curve25519 field arithmetic and for the RSA Montgomery arithmetic on x86_64, and for the P-256 and Curve25519 field arithmetic on
aarch64; SHA-512, MD4, MD5,
Poly1305 and the rest of the public-key arithmetic are portable Rust). The public-key half is the base of the in-house TLS/DTLS/QUIC stacks
planned in DEV-PLAN waves C and D; certificates are in [`akio-x509`](../akio-x509).

## Public-key timing

- Secret-dependent code has no secret-dependent branches or memory indices. P-384 and all
  scalar fields use 64-bit-limb Montgomery arithmetic (CIOS multiplication, squaring as a
  half-size product plus REDC) with masked final subtractions, generic over the limb count,
  constants derived at compile time. The P-256 base field has a dedicated reduction (`-p⁻¹ mod
  2⁶⁴ = 1`, so each step costs one real multiplication). The P-256 base field and group order
  invert by safegcd (Bernstein–Yang divsteps in libsecp256k1's half-delta form, signed 62-bit
  limbs: ten batches of 59 divsteps, the same for every input, conditions as masks); other
  inversions use 4-bit fixed windows over the public exponent `p - 2`. Curve25519 uses radix 2⁵¹
  with a dedicated squaring.
- On x86_64 with BMI2 + ADX (detected at run time; off with `AKIO_CRYPTO_PORTABLE=1`) the P-256
  field and order arithmetic and the X25519 ladder's field run in inline assembly (`mulx`,
  `adcx`/`adox`, corrections by `cmov` and `sbb` masks, straight-line code). The P-256
  operations run on a twin curve type that shares the Montgomery form and the base point tables;
  its Jacobian doubling (also `n` in a row), addition and mixed addition are whole-point `asm!`
  blocks over a small stack frame (products, reductions and the modular additions fused, the
  accumulator in registers), the safegcd divsteps are assembly too, and with AVX2 the table
  scans use `vpcmpeqq` masks over 256-bit loads.
- On aarch64 (every ARMv8.0 CPU, nothing to detect; off with `AKIO_CRYPTO_PORTABLE=1`) the P-256
  field and order arithmetic and the X25519 ladder's field run in inline assembly with
  `MUL`/`UMULH` products, `ADDS`/`ADCS`/`SUBS`/`SBCS` carry chains and `CSEL` corrections, on four
  64-bit limbs for both curves (the reduction modulo the P-256 prime uses shifts and subtractions
  only, as in OpenSSL's `ecp_nistz256-armv8`); inversions are safegcd with assembly divsteps
  (masks by `ASR`/`SBFX`), the P-256 additions use OpenSSL's formulas (12M + 4S, mixed 8M + 3S),
  and the doubling, table scans and 4-bit comb are the portable ones over that field. The design
  follows the instruction counts (a 4×64 product is 16 `MUL` + 16 `UMULH` against 25 128-bit
  products in radix 2⁵¹). On an Apple M4 Pro (docs/BENCHMARKS.md) P-256 runs at 1.25× ring
  (sign), 1.04× (verify), 1.00× (ECDH), 1.18× (key generation), X25519 at 1.04×; the portable
  code reaches about half of that. Whole-point assembly was not written for aarch64: a doubling
  (70 ns) is already near the latency bound of its field operations.
- P-521 (`p521`, ADR-049) has its own code: the base field `2⁵²¹ - 1` in nine unsaturated limbs
  (58 bits, the top one 57; the product's high half folds back doubled, one carry chain, the
  top carry re-entering at limb 0; additions end in one carry step done for every limb at
  once), inversion and square roots by fixed chains, the scalar field on the generic Montgomery
  code. Points use the complete projective formulas (no exceptional case to argue): ECDH by
  signed 5-bit Booth windows over `0·P … 16·P` (every lookup reads all 17 entries) with the
  doublings in Jacobian coordinates (dbl-2001-b maps the identity `(1:1:0)` to itself), key
  generation and signing by a signed 4-bit comb of 131 rows of affine multiples of `G`, every row
  read in full. Portable Rust only; `tools/ct-dudect` measures `p521-ecdh`, `p521-keygen` and
  `p521-sign`.
- Secret scalar multiplication on P-256 / P-384 uses Jacobian coordinates (`a = -3`: doubling
  4M + 4S, addition 11M + 5S, mixed addition 7M + 4S; the P-256 twin's assembly adds with
  12M + 4S and 8M + 3S, which need half the modular additions and subtractions). Variable base (ECDH): Booth-recoded signed
  5-bit windows (digits in `[-16, 16]`) over `1·P … 16·P`, every lookup reading all 16 entries,
  the negation a masked select. Fixed base: `k` recoded into signed 4-bit digits (masked
  arithmetic), one affine comb entry `|d|·16ⁱ·G` per digit, each lookup reading all 8 entries of
  the row; on the P-256 twin with AVX2, Booth-recoded signed 6-bit digits over a wider comb (43
  rows of 32 affine points `|d|·2⁶ⁱ·G`, 88 KiB built on first use), 43 mixed additions and every
  row read in full. The Jacobian formulas are incomplete: an accumulator still at the identity and a zero
  digit are masked selects, and equal operands cannot occur for scalars in `[1, n)` (the proofs
  are in `ec/mod.rs` and, for the wide comb, `ec/hw.rs`; they need `n mod 32 ≥ 17`, which a test
  checks). Decoding, validation and
  table construction keep the complete formulas (Renes–Costello–Batina).
- Ed25519 `[k]B` adds one affine Niels entry per signed 4-bit digit (complete unified addition,
  7M per digit). X25519 public keys are that `[k]B` mapped to `u = (1 + y)/(1 - y)`; the shared
  secret is the RFC 7748 ladder with masked swaps.
- RSA private operations: CRT exponentiation with fixed 5-bit windows over the full exponent
  length, every lookup reading all 32 table entries (AVX2 `vpcmpeqq` masks, else `ct` masks),
  base blinding (`rᵉ`, `r⁻¹` per key, inverted by Fermat in each prime field, squared after each
  use) and a check that `sᵉ = m` before releasing the signature. On x86_64 with AVX-512 IFMA the
  CRT halves of 2048-, 3072- and 4096-bit keys run in radix 2⁵² (20, 32 and 40 digits in `ymm` /
  `zmm` registers): almost Montgomery multiplication (results below `2p`, one masked reduction at
  the end), one `asm!` block per product with the low digit tracked in general-purpose
  registers, carries normalized with generate / propagate masks; no branch but the digit loop.
  The two halves of one signature run interleaved, one digit step of each per loop iteration
  (`Mont::pow2`, `ifma::pow_x2`), so their serial reduction chains overlap. The public operation
  `sᵉ mod n` (verification and that check) is square-and-multiply over the public exponent
  (`Mont::pow_public`), 16 squarings and two multiplications for `e = 65537`, on IFMA for 2048-,
  3072- and 4096-bit moduli (40, 60 and 80 digits).
  Otherwise, with BMI2 + ADX, Montgomery multiplication and squaring for 16 to 64 limbs are
  `asm!` blocks (`mulx` with two carry chains, rows unrolled, the final subtraction by
  `cmovnz`); the portable code is fixed-size CIOS. `R² mod p` comes from `64 + k` doublings and
  six Montgomery squarings (constant time; public moduli use one long division). Public `p`/`q`
  limb counts are not hidden.
- Known variable-time parts, all on public data: signature verification (ECDSA `u₁G + u₂Q` in
  Jacobian coordinates with width-7 / width-5 wNAF, a binary-GCD inversion of `s` and a
  projective `x ≡ r` check, Ed25519 `[s]B - [k]A` with interleaved wNAF, RSA `sᵉ`), table
  construction, point
  decoding/validation, the `Option`/`Result` outcome of range checks, RFC 6979's rejection loop
  (probability ~2⁻³²), `SecretKey::generate`'s rejection sampling, affine conversion branching
  on the identity (impossible for valid secret scalars).
- Limits: masks go through `std::hint::black_box`, which discourages but does not forbid the
  optimizer from reintroducing branches; without it LLVM does turn some masked modular
  corrections into jumps, so the barrier stays even where it costs speed (the assembly needs no
  barrier). The release x86_64 code (with the assembly) and aarch64 code (with the aarch64 assembly,
  and portable) of the
  secret-scalar paths was disassembled and every conditional branch listed (`src/ct.rs` has the
  recipe): P-256 / P-384 `ecdh_x_impl`, `base_mul_impl`, `sign_impl` with the inlined window
  and comb loops, the Jacobian doubling and additions (the whole-point assembly included), the
  wide comb and the AVX2 scans, the field and order multiplication, squaring and inversions
  (safegcd with both divsteps), the Ed25519 base multiplication and both X25519 ladders;
  for RSA `Mont::mul_into` / `sqr_into` (the BMI2 + ADX blocks inlined), `ifma::amm` (the
  IFMA blocks; the 64- and 80-digit ones serve the public operation, which also checks each
  signature before it is released: `Mont::pow_public` branches only on the public exponent), `ifma::amm_x2` (the three interleaved blocks), `ifma::pow`, `ifma::pow_x2`,
  `Mont::pow`, `Mont::pow2`, the AVX2 and portable table scans, `Mont::new`,
  `crt_combine` and `private_op`. The
  only branches are loop counters, public indices and bounds (and the limb-count dispatch,
  slice and allocation checks), the public exponent bits of the
  remaining Fermat chains, CPU-feature and `OnceLock` checks, the length of the output encoding,
  and the final "result is the identity" test. A dudect-style statistical timing test (`tools/ct-dudect`, Welch's t-test on fixed vs random secrets, hardware and portable paths) measures these paths as a black box; method and latest results in [docs/constant-time.md](../../docs/constant-time.md). Keys are not zeroized. The CPU
  instructions used (AES, carry-less multiplication, SHA, CRC32, AVX2, `mulx`, `adcx`/`adox`,
  `cmov`, `vpmadd52luq`/`vpmadd52huq`; on aarch64 `MUL`, `UMULH`, the flag-setting additions and
  `CSEL`) take constant time.

## Performance

AMD Ryzen 7 7800X3D (x86_64, one core), `cargo run --release -p akio-crypto --example bench`
and `--example pk_bench`; before = the previous release, the full tables and the TLS / KCP
numbers are in [docs/BENCHMARKS.md](../../docs/BENCHMARKS.md#cryptography-akio-crypto-cpu-acceleration):

| Operation | before | after | vs RustCrypto / ring |
|---|---:|---:|---:|
| SHA-1, 16 KiB (MB/s) | 697 | 2 543 | 1.00x sha1 |
| SHA-256, 16 KiB | 366 | 2 383 | 1.00x sha2 |
| CRC-32, 16 KiB | 19 992 | 74 885 | 1.02x crc32fast |
| AES-128-GCM seal, 16 KiB | 6 455 | 15 610 | 1.16x ring |
| AES-128-GCM seal, 1400 B | 4 249 | 10 632 | 1.46x ring |
| AES-128-GCM seal, 1 KiB | 4 539 | 10 433 | 1.32x ring |
| AES-128-GCM seal, 64 B | 611 | 1 383 | 1.29x ring |
| ChaCha20-Poly1305 seal, 16 KiB | 588 | 4 597 | 1.30x ring |
| ChaCha20-Poly1305 seal, 1400 B | – | 3 137 | 1.21x ring |
| ChaCha20-Poly1305 seal, 64 B | – | 481 | 0.98x ring |
| Ed25519 verify (op/s) | 18 289 | 27 714 | 0.87x ring |
| Ed25519 sign | – | 89 784 | 1.53x ring |
| X25519 agreement | 28 865 | 36 488 | 1.00x ring |
| P-256 ECDSA sign | 23 435 | 105 399 | 1.38x ring |
| P-256 ECDSA verify | 8 043 | 28 834 | 1.10x ring |
| P-256 ECDH | 10 075 | 33 904 | 1.12x ring |
| P-256 key generation | – | 158 921 | 1.40x ring |
| P-384 ECDSA verify | 2 426 | 4 330 | 2.34x ring |
| RSA-2048 PKCS#1 sign | 1 192 | 5 511 | 2.26x ring |
| RSA-2048 PKCS#1 verify | 39 244 | 200 748 | 3.07x ring |
| RSA-2048 verify + key parse | 5 850 | 153 716 | 2.35x ring |
| RSA-3072 PKCS#1 sign | 371 | 1 766 | 2.24x ring |
| RSA-3072 verify + key parse | 2 627 | 80 470 | 2.64x ring |
| RSA-4096 PKCS#1 sign | 156 | 899 | 2.60x ring |
| RSA-4096 verify + key parse | 1 400 | 50 850 | 2.90x ring |
| TLS 1.3 full handshakes/s, X25519 (akio-tls vs rustls + ring) | – | 5 027 | 1.00x rustls |
| TLS 1.3 full handshakes/s, secp256r1 | – | 4 552 | 0.89x rustls |
| TLS 1.3 full handshakes/s, X25519, RSA-2048 certificate | 775 | 3 270 | 1.82x rustls |

The public-key rows and the handshakes are from the P-256 / X25519 pass (before it: P-256 sign
34 152, verify 13 404, ECDH 10 380, X25519 30 696 op/s; handshakes 3 055 and 2 306/s). ring uses
assembly for AES-GCM, P-256, X25519 and RSA. The AES-GCM and CRC rows compare with the
previous VAES / VPCLMULQDQ-less code (`--example gcm-sizes` against ring, `--example bench`
against crc32fast); on Zen 4 the 512-bit kernel beat the same kernel on 256-bit registers at every
size. The AES-GCM rows are from the pass that moved the whole message into the AVX-512 kernel
(AAD, the last partial group under byte masks, the tag; short messages under one reduction:
1 KiB 1.00× → 1.32× ring, 1400 B 1.10× → 1.46×, 64 B 1.11× → 1.29×) and added a VAES-AVX2
kernel for CPUs without AVX-512 (1.55–2.35× the 128-bit kernel, measured on Zen 4 with the
AVX-512 kernel switched off). The whole-point P-256 pass (assembly doublings and additions, a 6-bit comb with AVX2
scans, safegcd inversions) moved P-256 against ring, measured in the same run on a loaded host
(docs/BENCHMARKS.md): sign 0.77× → 1.25×, key generation 0.94× → 1.33×, verify 0.98× → 1.04×,
ECDH 0.94× → 0.96×, secp256r1 handshakes 0.94× → 1.12× rustls. On a quiet host that code already did 1.08× ring in ECDH; OpenSSL's
`ecp_nistz256` point formulas (fewer modular additions) and a shorter reduction step then took
ECDH to 1.12×, sign to 1.38×, verify to 1.10× and key generation to 1.40× ring (a doubling 348
cycles, an addition 721, the variable-base multiplication 140.6k); the P-256 rows of the table
are from that last pass, on a quiet host. The RSA rows are from the RSA
pass (before = the code before it, same run, quiet host): BMI2 + ADX Montgomery assembly, the
IFMA exponentiation, 5-bit windows with one-pass AVX2 scans and `R²` by squarings or one
division took RSA-2048 signing from 0.49× to 1.61× ring (3072: 0.47× → 1.85×, 4096: 0.45× →
2.19×), verification from 0.60× to 1.22× (1.10×, 1.09×), verification including the key parse
(one certificate signature) from 0.09× to 1.02× (0.95×, 0.95×), and akio-tls handshakes with an
RSA-2048 certificate from 0.43× to 1.44× rustls. A 1024-bit Montgomery multiplication takes 805
cycles with BMI2 + ADX (squaring 681), a 1024-bit IFMA multiplication 416; on BMI2 + ADX alone
(no IFMA) RSA-2048 signing measured 0.99× ring. Running both CRT halves through one IFMA loop
then took signing to 2.20× ring (3072: 2.19×, 4096: 2.55×) and the RSA-2048 certificate
handshakes to 1.69× rustls. The public operation on IFMA (new 60- and 80-digit multiplications,
18 products for `e = 65537`, `R²` by a faster division) then took verification to 3.07× ring
(3072: 3.30×, 4096: 3.70×), verification with the key parse to 2.35× (2.64×, 2.90×; was 1.02×,
0.95×, 0.95×) and the handshakes to 1.82× rustls; the RSA and handshake rows of the table are
from that change, run against the previous code in the same runs. Karatsuba was not tried: at these sizes the
assembly row loops leave little to save. The VAES-AVX2 kernel then took whole messages (the
AAD, the tail through a stack buffer on four or eight ymm vectors, the length block and the tag
in the same call; it used to leave everything but whole 256-byte groups to the 128-bit path):
measured on Zen 4 with AVX-512 off, 200 B went from 1.00× to 1.84–1.90× the 128-bit kernel,
1 KiB from 1.47–1.75× to 1.81–2.12×, 64 B from 0.91–1.01× to 1.12–1.20×. The aarch64 assembly was
measured for the first time (Apple M4 Pro, above) and got assembly divsteps and OpenSSL's
addition formulas (sign +9%). Follow-ups: measuring the AVX2 kernel on Zen 3 / Alder Lake (no
such host was reachable), a shorter-latency P-256 field multiplication on aarch64 (the
doubling is bound by it).

## Testing

- Known answers: NIST CAVP (SHAVS, HMACVS, AESAVS ECB, GCMVS), FIPS 197, SP 800-38A, the GCM
  specification, RFC 1321, 2202, 4231, 5869, 6070, 3720, 4648, 8439, and Wycheproof (AES-GCM,
  ChaCha20-Poly1305, XChaCha20-Poly1305, HMAC-SHA1/SHA256, HKDF-SHA256), RFC 7693 and 9106,
  draft-irtf-cfrg-xchacha, and Go's golang.org/x/crypto (Argon2id, BLAKE2b,
  XChaCha20-Poly1305: `go_x_crypto.txt`, printed by `go_x_crypto.go`), vendored under
  `tests/data/`.
- `tests/compat.rs` cross-checks every primitive against the replaced crates (dev-dependencies
  only); `fuzz/` has differential targets `crypto_hash`, `crypto_aead` (also the VAES-AVX-512,
  VAES-AVX2, 128-bit and portable AES-GCM paths against each other, in place and out of place,
  and the AVX-512 /
  IFMA, AVX2 and portable ChaCha20-Poly1305 paths, the append paths of both included),
  `crypto_base64`.
- The append paths (`encrypt_append` / `decrypt_append`, which write into a vector's spare
  capacity without zero-filling it): on every AES-GCM and ChaCha20-Poly1305 kernel at every
  length 0..=600 and large sizes against the in-place paths, after bytes already in the vector,
  with exact, larger and missing spare capacity, the plaintext split between `src` and a trailer
  (the TLS 1.3 inner content type); a failed open leaves the vector as it was. The portable
  append paths and `fill::tests` also run under Miri (`append_portable`, `aead_rfc8439`, `gcm_spec_vectors`,
  `rejects_forgeries`, and four akio-tls `record::` tests), which checks that no byte of the spare capacity
  is read or exposed before it is written.
- The AVX-512 ChaCha20 and IFMA Poly1305 kernels (`chacha::tests`): every length 0..=600 and
  large sizes against the AVX2 and portable paths, misaligned, in place and out of place,
  forged tags, counters near the wrap, Poly1305 on all-ones blocks and extreme `r` / `s`; run
  natively on a CPU with AVX-512 IFMA (Zen 4).
- The wide AES-GCM kernels (`gcm::tests`): the AVX-512 and AVX2 ones (the latter forced with
  `AesGcm::with_cipher_avx2`) against each other, the 128-bit and the portable paths at every
  length 0..=600, large sizes and every AAD length 0..=300 and past 512, misaligned, in place and
  out of place (also with the input split between two buffers as the TLS 1.3 record layer has
  it), the 32-bit counter wrapping inside a group and inside a whole message's tail
  (`whole_message_counter_wraps`, against plain CTR and the separate tag), and large messages
  against ring; the CAVP and
  Wycheproof AES-GCM vectors run on every kernel. They need a CPU with VAES and AVX-512, so these
  tests are run natively on one (Zen 4).
- Hardware paths: unit tests compare each one with the portable code (`hardware_matches_portable`
  for AES, CTR, GCM, SHA-1, SHA-256, `hardware_matches_table` for CRC, the multi-block ChaCha20
  and Poly1305 against one block at a time, `ec::hw`, `ec::hw_aarch64`,
  `curve25519::hw` and `curve25519::hw_aarch64` `matches_portable` for every field routine and
  the X25519 ladder on random and edge values, `chains_match_portable` on long chains of
  dependent operations (aarch64),
  `ec::hw` `points_match_portable` for the whole-point doubling (limb for limb), addition and
  mixed addition (as points: their formulas give another representative) against the portable
  formulas on random points with random `Z`, every valid Wycheproof ECDH point, `P + P`,
  `P + (-P)` and the identity in both forms, and the modular halving on edge values, `safegcd` `matches_fermat` for
  both P-256 moduli, `twin_matches_portable` for P-256 key generation, ECDH, signing and
  verification, `bignum` `asm_matches_generic` for the BMI2 + ADX multiplication and squaring at
  every size against the generic CIOS on random values and 0, 1, m - 1, m - 2, R - 1, R - m with
  full and short top limbs plus a 200-step chain, `ifma_pow_matches` for the IFMA exponentiation
  against square-and-multiply with edge bases and exponents, `ifma_pow_x2_matches` for the
  interleaved pair (moduli with different top limbs, edge bases and exponents per half), `r2_constructions` for both `R²`
  computations, `pow_public_matches` for the public operation (IFMA or not) and `pow_vartime`
  against square-and-multiply on the generic CIOS with edge bases and exponents,
  `rem_matches_bitwise` for the long division against shift-and-subtract with dividends that
  need the quotient corrections, `be_conversions` for the byte conversions), and the
  whole suite also runs with `AKIO_CRYPTO_PORTABLE=1`, on x86_64 and aarch64.
- The Jacobian scalar multiplications are checked against the complete-formula references
  (`mul_ref`, `mul_base_ref`) on random scalars and on edge scalars (the ends of `[1, n)`,
  `n - 2|d|` for every Booth digit, carries into the comb's top row, every top digit of the wide
  comb), for P-256, P-384 and the P-256 twin (with its whole-point assembly and wide comb); X25519 public keys from the Edwards table against the ladder on `u = 9`.
- `cargo run --release -p akio-crypto --example bench` compares throughput with the replaced
  crates.
- Public key (`tests/pk_kat.rs`): Wycheproof X25519, Ed25519, ECDSA P-256/SHA-256 (DER and
  P1363), P-384/SHA-384 and SHA-512, P-521/SHA-512 (DER and P1363), ECDH P-256 (SPKI and raw
  points), P-384 and P-521, RSA PKCS#1
  v1.5 verification (2048/SHA-256, 3072/SHA-384, 4096/SHA-512), RSA-PSS verification
  (2048/SHA-256/32, 4096/SHA-512/64), RSA PKCS#1 v1.5 signature generation, RSA-OAEP decryption
  (2048/SHA-1, 2048/SHA-256, and SHA-1 to SHA-512 at 2048 to 4096 bits), RSA-OAEP encryption
  byte for byte against Go's `crypto/rsa` with a fixed seed (`go_rsa_oaep.txt`, printed by
  `go_rsa_oaep.go`, a unit test of `rsa`); RFC 7748, 8032 and
  6979 vectors in unit tests. Every "valid" vector is accepted and every "invalid" one rejected.
  P-521 also against RFC 6979 A.2.7 (SHA-512 and SHA-256, the values OpenSSL's deterministic
  ECDSA gives), and OpenSSL-made `id-RSASSA-PSS` keys with and without parameters (PKCS#8 and
  SPKI encodings byte-identical, OpenSSL's signatures verified, the restrictions enforced).
- `tests/pk_compat.rs` cross-checks against ring and RustCrypto p256/p384 (identical Ed25519,
  ECDSA RFC 6979 and RSA PKCS#1 signatures, the latter at 2048, 3072 and 4096 bits and also
  with the portable code forced; mutual verification; identical ECDH and X25519
  secrets; PKCS#8 keys both ways). `tests/sig_diff.rs` replays the `crypto_sig_verify` fuzz
  target (verification of valid, mutated and arbitrary signatures and keys against ring);
  akio-x509's tests cover OpenSSL-made keys and signatures.

## Credits

The AES core is adapted from the RustCrypto `aes` crate's fixsliced software backend (MIT OR
Apache-2.0), itself from Alexandre Adomnicai's fixslicing C code; GHASH follows BearSSL's
`ghash_ctmul64.c` by Thomas Pornin (MIT); Poly1305 follows poly1305-donna (public domain).
