# M15-T46: RSA encryption with OAEP against OpenSSL and Go

**Run 2026-12-17 on the benchmark host (`gpu51`, `192.168.1.3`) under `quiet.sh`; results and
hygiene details are in [report.md](report.md).** `akio-crypto` beats both OpenSSL 3.0.13 and Go
1.27.4 on every measured row: 2.23–2.74× OpenSSL and 3.63–9.38× Go on prepared OAEP encryption
(158.7k–165.2k op/s at 2048 bits, 56.8k–58.5k at 4096 bits), 1.06–1.08× OpenSSL and 3.80–3.86× Go
on prepared OAEP decryption (5,465–5,470 op/s at 2048 bits, 899–900 at 4096 bits), and 23.86×
OpenSSL / 2.90× Go on the MySQL full-auth step (`from_pem` + OAEP-SHA1 encrypt at 2048 bits:
116,783 op/s, 8.6 µs/op). No production change; nothing to optimise.

## What is compared

The DEV-PLAN section 4 row: **RSA encryption with OAEP** in `akio-crypto` `rsa` (ADR-203, akit
A329) — `PublicKey::encrypt_oaep`, `PrivateKey::decrypt_oaep`, `PublicKey::from_spki_der`, and
`PublicKey::from_pem`. Its left note: *"None needed: one public-key operation (an exponentiation
by `e`, as a verification) per MySQL full authentication."*

ADR-203 (`476a6c286`) added new OAEP and SPKI/PEM key-loading methods without modifying existing
RSA sign/verify paths, and `crates/akio-crypto/src/rsa.rs` has no subsequent diff on `main`.
Rather than a pre-feature A/B on unchanged sign/verify code, this benchmark measures the new
OAEP paths directly against two independent references named in ADR-203 and against
`akio-crypto`'s own PKCS#1 v1.5 verify/sign baselines on the exact same keys:

- **akio**: `crates/akio-crypto/examples/rsa-oaep-bench.rs` (`PublicKey::encrypt_oaep`,
  `PrivateKey::decrypt_oaep`, `PublicKey::from_pem`, plus `verify_pkcs1v15` / `sign_pkcs1v15`
  baselines). Single OS thread.
- **openssl**: [tools/openssl-oaep-bench.c](tools/openssl-oaep-bench.c) against the host's
  **OpenSSL 3** `libcrypto.so.3` (`EVP_PKEY_encrypt` / `EVP_PKEY_decrypt` with
  `RSA_PKCS1_OAEP_PADDING`, `EVP_PKEY_CTX_set_rsa_oaep_md` and `EVP_PKEY_CTX_set_rsa_mgf1_md`;
  `PEM_read_bio_PUBKEY` for the PEM-parse case). `libssl-dev` headers are `apt-get download`ed
  and unpacked under `$W/dev`; nothing is installed system-wide. Single OS thread.
- **go**: [tools/go-oaep-bench](tools/go-oaep-bench/main.go) against Go's standard library
  `crypto/rsa` (`rsa.EncryptOAEP`, `rsa.DecryptOAEP`, `pem.Decode` + `x509.ParsePKIXPublicKey`),
  which is what `fit`'s MySQL client uses. Pinned to `runtime.GOMAXPROCS(1)` (note: Go's runtime
  still keeps its own background threads, whereas `akio` and `openssl` are strictly
  single-threaded).

### Cases and like-for-like details

All three tools load the exact same PKCS#8 test keys (`crates/akio-crypto/tests/data/rsa2048_test_key.pem`
and `rsa4096_test_key.pem`, `e = 65537`), encrypt/decrypt a 32-byte payload (`[0x5a; 32]`) with
empty label `""` (matching MySQL `caching_sha2_password` / `sha256_password` full authentication),
and run a `--check` self-test before timing that:
1. Decrypts known Go 1.27 `rsa.EncryptOAEP` ciphertexts (`tests/data/go_rsa_oaep.txt` lines 4 and
   8, SHA-1 and SHA-256, `b"password\0"`).
2. Verifies round-trip encrypt -> decrypt for 2048-bit and 4096-bit with SHA-1 and SHA-256, plus
   SPKI `PUBLIC KEY` PEM parse -> encrypt -> decrypt.
3. Prints `spki_pem_sha256` of the 2048-bit SPKI PEM bytes; `on-host-build.sh` checks that all
   three tools hash the exact same PEM bytes.

Cases (31 rows per round × 5 rounds = 155 rows, 500 ms per row, CPUs 2–9, tool order alternating
per round):

- Prepared OAEP encrypt/decrypt (9 shared cases × 3 tools = 27 rows/round):
  - `rsa2048_enc_sha1`, `rsa2048_enc_sha256`, `rsa2048_dec_sha1`, `rsa2048_dec_sha256`
  - `rsa4096_enc_sha1`, `rsa4096_enc_sha256`, `rsa4096_dec_sha1`, `rsa4096_dec_sha256`
  - `rsa2048_pem_enc_sha1`: end-to-end MySQL full-auth step (parse SPKI `PUBLIC KEY` PEM +
    OAEP-SHA1 encrypt)
- `akio` internal baselines on the same keys (4 rows/round):
  - `rsa2048_verify_sha256`, `rsa2048_sign_sha256`, `rsa4096_verify_sha256`, `rsa4096_sign_sha256`

Known implementation differences (each library is called through its standard public API):
- **Randomness in encryption**: `akio-crypto`'s `encrypt_oaep` draws the seed via `getrandom(2)`
  on Linux; OpenSSL's `EVP_PKEY_encrypt` uses its userspace DRBG; Go's `crypto/rand.Reader` uses
  Go's standard CSPRNG.
- **Prepared context**: `akio` calls `PublicKey::encrypt_oaep` / `PrivateKey::decrypt_oaep` on
  the pre-parsed key; OpenSSL reuses a pre-initialized `EVP_PKEY_CTX`; Go reuses a pre-allocated
  `hash.Hash` (`rsa.EncryptOAEP` / `rsa.DecryptOAEP` resets it per call). In `rsa2048_pem_enc_sha1`,
  all three parse the SPKI PEM and create any key/context objects fresh on every iteration.

## Files

- `report.md`: full results, same-round ratios, reading, window hygiene, and not-measured list.
- `raw/`: `rows.tsv`, `summary.md`, `check.txt`, `env.txt`, `host-before.txt`,
  `host-after-clean.txt`, `row.log`, `driver.log`, `run.log`, `go.log`.
- `tools/openssl-oaep-bench.c`: OpenSSL 3 `EVP_PKEY` OAEP reference harness.
- `tools/go-oaep-bench/`: Go stdlib `crypto/rsa` OAEP reference harness (`go.mod`, `main.go`).
- `tools/on-host-build.sh`: syncs repo and tools to `gpu51` (`W=/root/m15t46`), builds all three
  binaries under `flock -s /root/bench.lock`, verifies `--check` and matching `spki_pem_sha256`,
  and records `env.txt`.
- `tools/row.sh`, `tools/driver.sh`, `tools/window.sh`, `tools/go.sh`: resumable split runner
  (one short process per row under `/root/akio-bench/quiet.sh run`, recording `quiet.state`,
  `fit-llm.service`, load average, `other_ms_s`, `engine_ms_s`, `contended`, `lost`).
- `tools/medians.py`: computes valid-row medians, min–max ranges, same-round ratios and hygiene
  summary from `raw/rows.tsv` (excluding `contended=yes` or `lost=yes` rows while keeping them
  in `raw/rows.tsv`).

## Reproducing

```sh
# 1. From the repo root on the working machine (builds on gpu51 and runs --check on all 3 tools):
bench/results/rsa-oaep-2026-12-17/tools/on-host-build.sh

# 2. On gpu51 (resumable quiet.sh windows, 5 rounds x 31 rows = 155 rows):
W=/root/m15t46; O=$W/out-1; mkdir -p "$O"
setsid nohup bash "$W/tools/go.sh" "$O" < /dev/null > "$O/go.log" 2>&1 &

# 3. Summarise fetched raw/rows.tsv:
python3 bench/results/rsa-oaep-2026-12-17/tools/medians.py bench/results/rsa-oaep-2026-12-17/raw/rows.tsv
```

Local smoke test (akio only — never publish macOS numbers):

```sh
cargo run --release -p akio-crypto --example rsa-oaep-bench -- --check
cargo run --release -p akio-crypto --example rsa-oaep-bench -- all 100
```
