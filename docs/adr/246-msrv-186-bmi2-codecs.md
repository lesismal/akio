# ADR-246: MSRV 1.86; BMI2 copies of the brotli and zstd decoding loops; a rule for `unsafe`

English | [简体中文](246-msrv-186-bmi2-codecs.zh-CN.md)

Status: accepted (2026-12-07). The workspace `rust-version`, akio-brotli (`decode`), akio-zstd
(`decode`, `huffman`), docs/rules.md rule 22, docs/unsafe-review.md. Task M13-T01.

## Context

The brotli and zstd decoders spend most of their time in bit readers: a variable shift of the
bit buffer and a mask of the low `n` bits per symbol. On x86_64 without BMI2 a variable shift
needs its count in `cl` and writes the flags; BMI2's SHRX takes the count in any register and
leaves the flags alone, and BZHI masks the low `n` bits in one instruction. The DEV-PLAN had
"BMI2 code paths in the codecs" open, waiting on the user's decision to raise the MSRV:
`#[target_feature(enable = "bmi2")]` on a safe function (target_feature 1.1) is stable from
Rust 1.86, and the workspace was on 1.85. Before it, the attribute was only allowed on
`unsafe fn`, so the whole loop would have had to be an `unsafe fn`.

Both crates were `#![forbid(unsafe_code)]`, and docs/unsafe-review.md said a `forbid` crate
stays so. Even on 1.86 the call from code without BMI2 into a BMI2 function is `unsafe` (the
caller vouches for the CPU), and no safe wrapper for it can live in another crate: a safe
function taking an `unsafe fn` pointer and a feature name could be passed any function.

## Decision

1. **MSRV 1.86** (`rust-version` in `Cargo.toml`; README, book, docs/api-stability.md and the
   comments that name it). 1.86 has been stable since April 2025, past the six months
   docs/api-stability.md asks. The CI `msrv` job reads the version from `Cargo.toml`.
2. **BMI2 copies of the three hot loops**: akio-brotli's command loop (`Decoder::commands`),
   akio-zstd's sequence loop (`Decoder::sequences`) and its Huffman literal decoder
   (`huffman::decode`). Each is one `#[inline(always)]` body with two callers: a portable
   `#[inline(never)]` copy, which compiles as the function did before, and on x86_64 a
   `#[target_feature(enable = "bmi2")]` copy. The entry point takes the BMI2 copy when
   `is_x86_feature_detected!("bmi2")` (std caches CPUID, so it is a load and a test per meta-block
   or block). The code is the same safe Rust; only its compilation differs. In the x86_64 release
   build, every variable `shr %cl` of the three loops becomes SHRX in the BMI2 copies (30 in
   brotli, 21 and 16 in zstd), and the bit masks use BZHI (30 in brotli, 7 in zstd's sequences).
   Header parsing, table building and the encoders are unchanged.
3. **`unsafe` in the two crates, at the dispatch only.** Both become `#![deny(unsafe_code)]`; the
   three calls into the BMI2 copies are the only `unsafe`, each with `#[allow(unsafe_code)]`
   and a `SAFETY:` comment, in the same function as the detection. They are in the unsafe
   inventory.
4. **A rule for `unsafe`** (the user's decision, docs/rules.md rule 22, both languages): as little
   `unsafe` as possible rather than none outside the system crates. A crate without `unsafe` stays
   `#![forbid(unsafe_code)]`; a real need that safe Rust cannot meet (syscalls and FFI, memory the
   kernel writes, CPU instructions behind runtime detection, a measured hot-path gain) relaxes it
   to `#![deny(unsafe_code)]` with `unsafe` allowed only where needed, an ADR, the inventory entry,
   and thorough tests: every path through the `unsafe` code and its fallback, the edges of its
   invariant, Miri for pure memory work, fuzzing or differential tests for peer input.
   docs/unsafe-review.md's procedure and SECURITY.md say the same.

## Verification

- Unit tests `cpu::tests::bmi2_and_portable_agree` in both crates: the same streams (empty,
  text, incompressible noise, mixed data with block switches, UTF-8, several levels; truncated,
  corrupted and over-limit streams too) decode through both copies, with the one-shot and the
  streaming decoder fed in 97-byte pieces, and the results and errors agree. A test-only switch
  forces the portable copy, so on a BMI2 CPU both copies run.
- The existing suites of both crates (round trips, the replayed fuzz corpora, the reference
  vectors) pass on aarch64 (portable copy only); clippy passes for aarch64 and x86_64; the
  workspace checks with Rust 1.86.
- The BMI2 copies run only on x86_64 with BMI2, and macOS's Rosetta reports no BMI2, so the two
  crates' tests were run on the Linux x86_64 host (Zen 4, BMI2), release build, at commit
  44c41e3a: all pass, both `bmi2_and_portable_agree` tests included (CI was not running jobs at
  the time).

## Consequences

- Builds need Rust 1.86. akit's MSRV is akio's.
- Code size: the three loops exist twice on x86_64.
- Not measured (rule 20): the DEV-PLAN benchmark status table has the row, `tools/codec-bench
  brotli|zstd` against libbrotli and libzstd, BMI2 copies against the portable ones.
- Not done: BMI2 for the encoders' bit writers and match finders, and the decoders' header
  parsing; an AArch64 counterpart (its shifts need no special register).
