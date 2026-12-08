# External security review: the package

English | [简体中文](README.zh-CN.md)

This is what an external reviewer of akio needs to start: what to review, the threat model, the
entry points and trust boundaries, the `unsafe` code, the testing already done, the known
limitations, how to build and run the tests, and what akio's own reviews found. Who might do the
review, what to ask them and where the engagement stands are in [engagement.md](engagement.md).

Task M14-T01. Requested by akit as
[A225](https://github.com/lesismal/akit/blob/main/docs/akio-api-requests.md#a225-an-external-security-review-of-akios-cryptography-tls-http-parsers-and-webassembly)
for its threat model's limitation L15: every connection akit serves goes through akio's own
TLS, X.509, cryptography and HTTP parsers, none of which is a widely reviewed library, and all of
which have had only akio's internal review.

## The target

| | |
|---|---|
| Repository | <https://github.com/lesismal/akio> |
| Version | `1.0.0-rc.1` (workspace version in `Cargo.toml`) |
| Commit | prepared at `d1565ea0`; the commit under review is fixed when the engagement starts and written in [engagement.md](engagement.md#status) |
| Language | Rust, edition 2024, MSRV 1.86 (development uses 1.95.0: `RUSTUP_TOOLCHAIN=1.95.0`) |
| Platforms | Linux (epoll, io_uring) and macOS (kqueue); x86_64 and aarch64 |
| Dependencies | none outside the workspace in the crates in scope (only `std`); test-only crates (rustls, ring, RustCrypto, rcgen, rustls-webpki, ml-kem) are dev-dependencies, used as references |
| Security policy | [SECURITY.md](../../SECURITY.md) |

## Scope

In the order akit suggests (A225); each part can be a separate phase of one engagement.

### Phase 1: cryptography, TLS and X.509

| Crate | Size (src, lines) | What |
|---|---:|---|
| `akio-crypto` | 35,500 | Every primitive the protocols use, in Rust on `std` only: SHA-1/2/3, MD5, BLAKE2b, SHAKE; HMAC, HKDF, PBKDF2, Argon2id, bcrypt; AES (AES-NI/ARMv8 or fixsliced), AES-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305, SEED; X25519, X448, Ed25519, Ed448, P-256/P-384/P-521 ECDH and ECDSA, RSA (PKCS#1 v1.5, PSS, OAEP; CRT with blinding), DSA verification; **ML-KEM-768** (FIPS 203); DER, PEM, PKCS#8/SEC1/PKCS#1/SPKI keys; OS randomness and a ChaCha20 DRBG |
| `akio-tls` | 19,800 | TLS 1.3 (full and PSK handshakes, HRR, KeyUpdate, client certificates, 0-RTT with anti-replay, tickets under rotating keys) and TLS 1.2 (ECDHE + AEAD only, extended master secret, renegotiation refused); groups X25519MLKEM768, X25519, P-256, P-384, X448, P-521; OCSP stapling, CRLs, certificate compression, `record_size_limit`; kTLS offload (feature `ktls`) |
| `akio-x509` | 5,800 | Strict DER certificate parsing, path building and validation (RFC 5280 subset: constraints, key usage, EKU, name constraints, policies), RFC 6125 name matching, CRLs (complete, delta, indirect), OCSP responses, CSRs, generation |

Priorities within phase 1:

1. **The TLS 1.3 and 1.2 state machines** (`akio-tls/src/proto/client.rs`, `server.rs`,
   `conn.rs`, `session.rs`): message order, transcript, key schedule, downgrade protection, PSK
   binders and resumption (which must meet the configuration's client authentication: fixed in
   M13-T22), 0-RTT acceptance and replay, HelloRetryRequest, KeyUpdate, alerts.
2. **The record layer** (`proto/record.rs`, `proto/codec.rs`): length checks, padding, sequence
   numbers, plaintext before and after the handshake (an unprotected alert after it is now
   refused: M13-T22), the AEAD output written into spare capacity (`akio-crypto/src/fill.rs`).
3. **Certificate verification** (`akio-x509/src/verify.rs`, `cert.rs`, `name.rs`, `policy.rs`,
   `crl.rs`, `ocsp.rs`) and how akio-tls uses it (`proto/sig.rs`, `trust.rs`, `system.rs`).
4. **The constant-time paths** of akio-crypto: field and scalar arithmetic, scalar
   multiplication, RSA private operations and OAEP decoding, AEAD tag checks, `ct.rs`, and the
   hand-written assembly (`ec/hw.rs`, `ec/hw_aarch64.rs`, `curve25519/hw*.rs`, `bignum/hw.rs`,
   `bignum/ifma.rs`, `gcm/hw/vaes.rs`, `chacha/hw/avx512.rs`, `chacha/hw/ifma.rs`).
5. **ML-KEM-768** (`mlkem768.rs`): FIPS 203 conformance, implicit rejection, the Barrett
   `Compress` (KyberSlash), the hybrid secret's construction in `akio-tls/src/proto/kx.rs`.
6. **Signature verification** across key and signature encodings (`pkey.rs`, `der.rs`, `rsa.rs`,
   `ec/`, `ed25519.rs`, `ed448.rs`, `dsa.rs`): malleability, strictness, DER edge cases.

### Phase 2: the HTTP/1 and HTTP/2 parsers

| File | Size (lines) | What |
|---|---:|---|
| `akio-ws/src/http1.rs` | 840 | The HTTP/1 request and response head parser (shared with WebSocket handshakes) |
| `akio-http/src/parse.rs` | 660 | Request framing on top of it: `Content-Length`, `Transfer-Encoding`, chunked bodies, trailers, chunk extensions |
| `akio-http/src/session.rs` | 1,360 | The HTTP/1.1 connection state machine: keep-alive, pipelining, `Expect: 100-continue`, upgrades (h2c, WebSocket), timeouts, limits |
| `akio-http/src/h2.rs` | 3,130 | The HTTP/2 server connection: frames, streams, flow control both ways, CONTINUATION, trailers, extended CONNECT, GOAWAY, the h2c upgrade, abuse limits |
| `akio-http/src/hpack.rs` | 1,430 | HPACK encoder and decoder, Huffman both ways (also used by akio-h3's QPACK) |
| `akio-http/src/client.rs`, `h2client.rs` | 6,020 | The clients' response parsing (response framing, request splitting: M13-T22) |

Questions here: request smuggling and desync between akio and a front or back end (CL/TE, obsolete
line folding, whitespace, bare CR or LF, duplicate headers, `Transfer-Encoding` lists, chunk
sizes and extensions, trailers, pipelining, `Upgrade`); HTTP/2 to HTTP/1 translation by an
application that proxies (pseudo-headers, connection-specific headers, `content-length` against
DATA); HPACK table and integer handling; flow control and memory per connection; the known HTTP/2
denials of service (Rapid Reset CVE-2023-44487, CONTINUATION floods, the CVE-2019-95xx family:
`H2Config::max_resets`, `max_control_frames`, `max_conn_pending_bytes`).

### Phase 3 (if the engagement can extend): akio-wasm

`akio-wasm` (10,400 lines): akit's plugin runtime, a WebAssembly decoder, validator, translator and
interpreter with metering and bounded resources. The question is whether a hostile module can
escape the sandbox's bounds (memory, tables, stack, fuel, host calls) or crash the host.

### Out of scope

The other 40 crates (QUIC, HTTP/3, DTLS, WebRTC, media, BitTorrent, DPDK, the I/O backends and so
on), except where a phase-1 or phase-2 component reaches them; tools, benchmarks and examples;
denial of service that needs more than the configured limits allow. Findings outside the scope are
welcome all the same.

## Threat model and attacker capabilities

akio is a library: the application chooses the configuration and is trusted; peers are not.

| Component | Attacker | Can | Must not be able to |
|---|---|---|---|
| TLS server | anonymous network client | send any bytes in any order, at any speed; open many connections; replay captured traffic (incl. 0-RTT); offer any versions, suites, groups, extensions | read or forge application data; impersonate a client that authenticates; resume a session the configuration would not accept; make the server accept replayed 0-RTT beyond the documented window; crash, hang or exhaust memory past the limits |
| TLS client | malicious or man-in-the-middle server | present any chain, staple any OCSP response, choose any parameters it may, send any records | be accepted for a name it has no valid certificate for; downgrade the version or the group; truncate the stream undetected |
| X.509 | anyone who supplies certificates, CRLs or OCSP responses | craft DER, chains, name constraints, policies, CRLs | get a chain accepted that RFC 5280 (within the documented subset) rejects; trigger a panic, quadratic path building or unbounded memory |
| akio-crypto | a network observer timing operations; a peer choosing public inputs (points, signatures, ciphertexts, keys) | measure timing of handshakes and record decryption from the network or a co-located process; submit invalid or malformed inputs | learn secret keys, nonces or plaintext from timing (beyond what the protocol reveals) or from fault behaviour; get a forged signature verified; crash the process |
| HTTP/1 server | anonymous client, possibly behind or in front of another proxy | send arbitrary heads and bodies, slowly or quickly, pipelined | have one request read as two (or two as one) by akio and a peer proxy; exceed the header, body and time limits; crash or hang the connection's I/O thread |
| HTTP/2 server | anonymous client | send any frame sequence, any HPACK, many streams, resets, windows | exhaust memory or CPU past the limits; corrupt the HPACK state; bypass request validation |
| HTTP clients | malicious upstream server | send any response | desynchronize the connection pool (a response read as part of another request's) |
| akio-wasm (phase 3) | an untrusted plugin module | supply any module bytes and call any export | read or write host memory, exceed its budgets, crash the host |

Not in the model: an attacker with code execution in the process, the kernel or the hardware
(physical side channels, power analysis, Rowhammer), and microarchitectural attacks across
processes beyond timing (Spectre-class, cache attacks on shared cores: akio-crypto aims for
constant time, not for resistance to every cache side channel). Keys are not zeroized on drop.

## Entry points and trust boundaries

Everything from the network crosses one boundary: bytes from a socket arrive in a handler's
`on_data` on the connection's I/O thread (one thread runs many connections; a panic there takes
them all down, so a panic on peer input is a denial of service).

| Boundary | Entry point (untrusted input enters) | Fuzz target |
|---|---|---|
| TLS records | `akio-tls/src/proto/record.rs` (`RecordLayer`): every byte a peer sends | `tls_record` |
| TLS handshake, server | `proto/server.rs` from the ClientHello on | `tls_server` |
| TLS handshake, client | `proto/client.rs` from the ServerHello on | `tls_client` |
| Certificates in a handshake | `proto/sig.rs`, `trust.rs` into `akio-x509` `Verifier` | `x509_parse`, `x509_policy` |
| CRLs, OCSP, CSRs | `akio-x509` `crl.rs`, `ocsp.rs`, `csr.rs` (CRLs and OCSP may be fetched by the application from anywhere) | `x509_crl`, `x509_ocsp`, `x509_csr` |
| System trust store (macOS) | `akio-tls/src/system.rs` (the trust settings plist) | `tls_trust_plist` |
| Key exchange shares | `proto/kx.rs` into X25519, X448, P-256/384/521, ML-KEM-768 encapsulation keys and ciphertexts | `crypto_mlkem` |
| Signatures and keys | `akio-crypto` `pkey.rs`, `der.rs`, `pem.rs` | `crypto_sig_verify`, `crypto_ed448_dsa` |
| AEAD records | `gcm`, `chacha` open | `crypto_aead` |
| Hashes, base64 | `hash`, `base64` (PEM, cookies, tokens) | `crypto_hash`, `crypto_base64` |
| HTTP/1 heads | `akio-ws/src/http1.rs` via `akio-http/src/parse.rs` | `http1_request`, `http1_server` |
| HTTP/1 bodies | `parse.rs` chunked decoder | `http1_chunked` |
| HTTP/1 responses (client) | `akio-http/src/client.rs` | `http1_client` |
| HTTP/2 frames | `akio-http/src/h2.rs` `Core` | `h2_server`, `h2_websocket` |
| HPACK | `akio-http/src/hpack.rs` `Decoder` | `hpack` |
| Cookies, PROXY protocol | `cookie.rs`, the PROXY header in akio-core | `cookie_parse`, `proxy_header` |
| WASM modules (phase 3) | `akio-wasm` decode, validate, execute | `wasm_decode`, `wasm_exec`, `wasm_diff`, `wasm_smith_config` |

Trusted, from the application: the TLS and HTTP configurations, certificate chains and private
keys, root stores, ticket keys and anti-replay stores, handlers. The configuration is still checked
(builders return errors), but a hostile configuration is not in the model.

Concurrency: each connection's protocol state is owned by its I/O thread; HTTP/2 shares one
connection's state (`Core`, behind a mutex) with handlers that answer from other threads, and user
code is never called with that lock held.

## The `unsafe` code

The crates in scope are `#![forbid(unsafe_code)]` except `akio-crypto`, which is
`#![deny(unsafe_code)]` with `unsafe` allowed only in the modules that use CPU instructions and in
`fill`. From `python3 -I tools/unsafe-inventory.py` at `d1565ea0`:

| Crate | `unsafe` blocks | `unsafe fn` | `unsafe impl` |
|---|---:|---:|---:|
| `akio-crypto` | 167 | 83 | 0 |
| `akio-tls`, `akio-x509`, `akio-http`, `akio-ws`, `akio-wasm` | 0 | 0 | 0 |

In akio-crypto, by file: `aes/hw.rs` 70, `gcm/hw.rs` 48, `crc/hw.rs` 25, `hash/hw.rs` 22, `ec/hw.rs`
18, `chacha/hw.rs` 16, `ec/hw_aarch64.rs` 9, `bignum/hw.rs` 9, `cpu.rs` 7, `gcm/hw/vaes.rs` 6,
`chacha/hw/avx512.rs` 6, `curve25519/hw.rs` 5, `curve25519/hw_aarch64.rs` 5, `fill.rs` 4,
`bignum/ifma.rs` 4, `chacha/hw/ifma.rs` 2, `aes/vaes.rs` 2 (occurrences of `unsafe `). They are
intrinsics and `asm!` behind run-time CPU detection (`cpu.rs`), each with a portable fallback
(`AKIO_CRYPTO_PORTABLE=1` forces it), and `fill.rs`, which lets the record layer seal and open into
a vector's spare capacity without zero-filling it. Every site has a `SAFETY:` comment
(`tools/unsafe-inventory.py --check`). The procedure and akio's 1.0 `unsafe` review (findings F1-F12,
all outside these crates): [unsafe-review.md](../unsafe-review.md).

With the `ktls` feature, `akio-tls` hands keys to the kernel through `akio-sys` (outside the scope;
reviewed in the `unsafe` review).

## Testing and analysis already in place

| What | Where | Covers |
|---|---|---|
| Fuzzing (cargo-fuzz, libFuzzer) | `fuzz/fuzz_targets/` (132 targets, 28 in scope: see the table above), seed corpora in `fuzz/corpus/`, dictionaries in `fuzz/dict/`; `fuzz/run-all.sh`; CI job `fuzz` runs every target for 5 minutes per pre-release | the entry points above; differential targets for WASM (`wasm_diff`) |
| Known-answer and differential tests | `akio-crypto/tests/`: NIST CAVP (AES, GCM, SHA, HMAC, DSA), ACVP ML-KEM-768 (keygen, encaps/decaps), Wycheproof (AES-GCM, ChaCha20-Poly1305, ECDH and ECDSA on P-256/384/521, Ed25519, HKDF, more), comparisons with RustCrypto, ring, `ml-kem` and Go (`compat.rs`, `pk_compat.rs`, `mlkem_compat.rs`, `sig_diff.rs`) | correctness of the primitives, edge cases of the verifiers |
| Constant-time, statistical | `tools/ct-dudect` (dudect-style Welch t-test on the real binaries, hardware and portable paths); method and results in [constant-time.md](../constant-time.md); CI job `ct-dudect` (informational) | the secret-scalar paths, RSA, AEAD tag checks, HMAC verify, `ct.rs` |
| Constant-time, by inspection | `akio-crypto/src/ct.rs` (the disassembly recipe and the last listing of conditional branches in the secret-scalar paths) | x86_64 and aarch64 point arithmetic |
| TLS interoperability | `tools/interop/tls/run.sh`: OpenSSL 3, Go `crypto/tls`, GnuTLS, both directions, every suite, group and certificate type, resumption, HRR, 0-RTT, OCSP, compression | conformance |
| BoGo | `tools/interop/tls/bogo.sh` with the shim `akio-tls/examples/bogo-shim.rs`; BoringSSL's runner at a pinned commit; disabled areas and known failures with reasons in `bogo_config.json` (109 entries) | negative and edge-case handshakes |
| tlsfuzzer | `tools/interop/tls/tlsfuzzer.sh` | protocol conformance scripts for TLS 1.3 and 1.2 |
| PKITS | `tools/pkits/prepare.sh` + `akio-x509/tests/pkits.rs` (every test of section 4, revocation hard-fail; unsupported tests listed with reasons) | path validation |
| X.509 differential | `akio-x509/tests/interop.rs` against rustls-webpki | verification decisions |
| h2spec | `tools/h2spec/run.sh` (strict), CI job `h2spec` | HTTP/2 conformance |
| HTTP tests | `akio-http/tests/` (smuggling cases in `http.rs`, `features.rs`, `client.rs`; frames in `h2_frames.rs`, `h2_client_frames.rs`; limits, slow peers, cuts in `body_limit.rs`, `timeouts.rs`, `chaos.rs`) | behaviour and limits |
| Sanitizers, Miri | `tools/sanitizers/` (ASan + LSan, TSan over the workspace tests, CI job `sanitizers`); Miri on the pure-Rust crates (CI job `miri`) | memory safety, including the hardware crypto paths under ASan |
| Supply chain | `cargo deny check`, `cargo audit` (CI job `supply-chain`), [deny.toml](../../deny.toml) | dependencies |
| Coverage | `tools/coverage/run.sh` (cargo-llvm-cov, both I/O backends), CI job `coverage` | which lines the tests reach |

## Known limitations

Already known and documented; a reviewer's view on each is welcome, but they are not news.

- **Constant time is argued, not enforced.** Masks pass through `black_box`; nothing stops the
  compiler from reintroducing branches into the Rust code (the assembly of the point operations
  was checked for conditional branches). Keys are not zeroized on drop.
- **ML-KEM-768 decapsulation's timing depends on its data, cause unknown.** Its constant-time
  claim (no secret-dependent branches, indices or divisions; Barrett `Compress`) rests on the
  code. The first dudect run (2026-12-08, [constant-time.md](../constant-time.md#latest-results))
  finds valid against invalid ciphertext at the noise floor (|t| 5.2–6.3, a few cycles in
  220,000), but a large difference whenever the inputs repeat: about 138,000 cycles when the key
  and ciphertext are the same every time, 179,000 when the key varies, 221,000 when the
  ciphertext varies (|t| in the thousands, with the special and with a fixed random class). The
  x86_64 disassembly shows no data-dependent branch or division. Not yet explained; a reviewer's
  eye on it is especially welcome.
- **`x25519-keygen` with the all-zero scalar** shows a |t| above 4.5 in some dudect runs and not
  in others (a difference of 0.1 to 2.5 cycles in about 42,000; none with a fixed random scalar).
  [constant-time.md](../constant-time.md#latest-results) reads it as a data-dependent power or
  clock effect of an operand stream that is almost all identity-point constants rather than a code
  path, but it is not explained or fixed. `p256-sign` on the portable path was borderline (5.26
  once, not reproduced). A longer run on a quiet host with a fixed core clock is still to do.
- **P-521 was not disassembled**: its constant-time argument is the source and the dudect
  measurement only.
- **`rsa2048-oaep-decrypt-check`** has been measured on an Apple M-series Mac only, not on the
  x86_64 benchmark host.
- **X.509 subset**: no signed OCSP requests, no network fetching (the application fetches CRLs and
  OCSP), name-constraint forms other than DNS, IP, directoryName, rfc822Name and URI fail closed,
  no DSA parameter inheritance, names chain by DER bytes (no RFC 4518 folding). Revocation checking
  is off by default.
- **TLS 1.2** offers ECDHE with AEAD suites only (no RSA key exchange, no CBC), refuses
  renegotiation. No ECH, no DTLS in scope.
- **HTTP/2 streamed request bodies** have no size limit of their own (the handler that streams
  bodies sets its own); buffered ones are bounded by `max_body_bytes`.
- **kTLS hardware offload** (`Ktls::Hardware`) is unverified on a real NIC (task M13-T04).

## Building and running the tests

```sh
git clone https://github.com/lesismal/akio && cd akio && git checkout <commit>
export RUSTUP_TOOLCHAIN=1.95.0
cargo build -p akio-crypto -p akio-tls -p akio-x509 -p akio-http
cargo test -p akio-crypto -p akio-tls -p akio-x509 -p akio-ws -p akio-http
AKIO_CRYPTO_PORTABLE=1 cargo test -p akio-crypto     # the portable fallbacks
```

On Linux, the io_uring backend: `AKIO_TEST_BACKEND=uring AKIO_DEFAULT_BACKEND=uring cargo test ...`.
Long runs go through `tools/test-timeout.sh` as the cargo runner (it reports and kills a hung test
binary).

Fuzzing (nightly and cargo-fuzz):

```sh
cargo +nightly fuzz list --fuzz-dir fuzz
fuzz/run-all.sh 600 8 tls_server tls_client tls_record x509_parse h2_server hpack http1_request
```

Constant time (a quiet machine, pinned to one core):

```sh
cargo build --release -p ct-dudect
taskset -c 2 target/release/ct-dudect --seconds 60 --json hw.json
AKIO_CRYPTO_PORTABLE=1 taskset -c 2 target/release/ct-dudect --seconds 60 --json portable.json
```

Interop and conformance: `tools/interop/tls/run.sh` (OpenSSL 3, Go), `tools/interop/tls/bogo.sh`,
`tools/interop/tls/tlsfuzzer.sh` (Docker), `tools/pkits/prepare.sh /tmp/pkits` then
`PKITS_DIR=/tmp/pkits cargo test -p akio-x509 --test pkits -- --ignored`, `tools/h2spec/run.sh`
(Docker). Sanitizers: `tools/sanitizers/run.sh --docker address akio-crypto akio-tls akio-http`.
`unsafe`: `python3 -I tools/unsafe-inventory.py --check`.

The maintainers' benchmark host is not part of the engagement; a reviewer's own load testing on
their own machines is welcome.

## akio's own reviews so far

- **The 1.0 `unsafe` review** ([unsafe-review.md](../unsafe-review.md)): every `unsafe` site
  against a checklist, Miri, sanitizers; twelve findings fixed (F1-F12), none in the crates in
  scope.
- **The constant-time work** ([constant-time.md](../constant-time.md)): disassembly of the
  secret-scalar paths and the dudect harness, with its sanity checks.
- **The 2026-12-07 internal security review** of the whole workspace (agent-assisted, by the
  maintainer), fixed the same day:
  - **High** (M13-T21, commit `15ed55bf`): WebDAV PUT bodies unbounded in memory; QUIC
    out-of-order STREAM and CRYPTO data pinning received packets without bound; two DPDK stacks
    able to poll one queue.
  - **Medium** (M13-T22, commit `be4abef1`, [ADR-247](../adr/247-secure-web-defaults.md)): in the
    scope here, akio-tls and akio-dtls refusing unprotected alerts after the handshake and making
    resumption meet the configuration's client authentication; akio-x509 comparing name
    constraints on canonical DNS names and excluding wildcards by host exclusions; akio-http
    refusing non-digit and differing `Content-Length`s (also on HTTP/2), chunk extensions with
    control characters or over 4 KiB, ambiguous response framing in the client, and request
    splitting through the client's URL, method and header names. Also, outside the scope: same-origin
    WebSockets, signed `__Host-` CSRF tokens and a bounded, /64-keyed rate limiter by default
    (ADR-247), and fixes in akio-epoll, akio-quic, akio-h3, akio-regex, akio-webdav,
    akio-bittorrent and akio-uring.
  - The details are in [CHANGELOG.md](../../CHANGELOG.md) under the unreleased section's
    "Security" entries. The review's raw notes are not published; the maintainer can share them
    with the reviewer.

These were done by the people who wrote the code, which is what the external review is for.

## What we want to learn

1. Any way for a network peer to break the confidentiality, integrity or authentication TLS
   promises, in either role, with the configurations the builders allow.
2. Any certificate chain, CRL or OCSP response akio-x509 accepts that it should not.
3. Any secret-dependent timing in akio-crypto's secret paths (the assembly included), and whether
   the dudect method and the disassembly check are sound and enough.
4. Whether ML-KEM-768 and the X25519MLKEM768 hybrid are implemented as FIPS 203 and
   draft-ietf-tls-ecdhe-mlkem say.
5. Any HTTP/1 or HTTP/2 input that akio frames differently from a conforming peer (smuggling), or
   that makes it use memory or CPU past its limits.
6. Any panic, infinite loop or unbounded allocation on peer input in the scope (a panic on an I/O
   thread is a denial of service for all its connections).
7. Whether the `unsafe` in akio-crypto is sound, in particular the run-time CPU dispatch and
   `fill`.
8. What should be tested or fuzzed that is not, and which of the known limitations above matter
   most.

## Findings

Report findings as [SECURITY.md](../../SECURITY.md#external-security-review) says: privately,
through GitHub's private vulnerability reporting, each with its severity, the affected code, a
reproduction (a test, a fuzz input or a packet capture) and a suggested fix. The final report is
filed under `docs/security-review/` and linked from SECURITY.md; each finding is fixed, or
recorded in SECURITY.md as accepted with the reason.
