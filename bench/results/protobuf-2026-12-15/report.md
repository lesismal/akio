# Protobuf runtime optimization (M15-T16)

Measured 2026-12-15 (UTC `2026-12-14T18:33:45Z`–`18:40:38Z`) on the benchmark host (`gpu51`,
`192.168.1.3`) under `/root/akio-bench/quiet.sh run`, one job in one window: AMD Ryzen 7 7800X3D
(8 cores / 16 threads), Linux `7.0.0-44-generic`, Rust `1.100.0` (`0ef1bc386 2026-11-09`).
`gnome-remote-desktop.service` and `fit-llm.service` were stopped and the power profile was set to
`performance` for the window (all restored on exit). Load average stayed at `1.00–1.16` across all
5 `pb-bench` rounds (single pinned thread on CPU 2) and rose to `8.74 4.41 4.96` during the
12-thread `grpc-bench` rounds. All 270 TSV rows completed with **0 failed calls** and **0 `FAILED`
rows**.

## Provenance

- `before`: `main` at `122bfb34` (`crates/akio-protobuf/src`, `crates/akio-protobuf-build/src`,
  `crates/akio-grpc/src` materialized into `src-before` with the exact same `pb-bench.rs` and
  `grpc-bench.rs` harnesses).
  - `pb-bench-before` sha256: `8680a8c55a07e248d0054db9f799cd8a7c748ebca490d986ec1144c5ccee8ac0`
  - `grpc-bench-before` sha256: `331d7fa1401f66d1e8f4e900b2db3e91ab92758e23ac6eff0fded777d79c09c4`
- `after`: `team/TM1/M15-T16` at `162ff054` (`df3e4b50` + `162ff054`).
  - `pb-bench-after` sha256: `642824e2dd8d8f631345c4eddfebb3afff474706418c6e50e4b50fbbd6b2fae7`
  - `grpc-bench-after` sha256: `6c827cdbfb5a56b3213f4ea524f206c2107f9b5d83c7306f5f482d95330f9274`
- `prost` reference: `prost 0.13` compiled into the same `pb-bench-after` binary and timed back to
  back on the same inputs.
- Both crates remain `#![forbid(unsafe_code)]` (`0` unsafe blocks in `akio-protobuf`,
  `akio-protobuf-build`, and `akio-grpc`; verified by `tools/unsafe-inventory.py --check`).

## What changed

1. **Inlined 1..8-byte branchless SWAR varint decoder (`akio-protobuf::encoding::Reader::read_varint`)**:
   1-byte fast path followed by an inline 8-byte little-endian SWAR load (`pack_u56`) that decodes
   any 2..8-byte varint without a per-byte loop or cross-crate call; 9..10-byte varints (such as
   negative `int32`s) and `< 8 B` buffer tails go to `read_varint_slow`.
2. **Fast 1-byte and 2-byte tag encode/decode (`put_tag`, `Reader::read_tag`)**:
   direct 1-byte (fields `1..=15`) and 2-byte (fields `16..=2047`) paths without routing through
   the general varint loop; `read_tag_slow` marked `#[cold]`.
3. **Inlined `int32` / `bool` / `u32` scalar codecs (`put_int32`, `Bool`, `Uint32`, `Sint32`)**:
   `put_int32` and `Int32::encode` are `#[inline(always)]` with a single 10-byte
   `extend_from_slice` for negative `i32` (replacing 10 `Vec::push` iterations) and a tight `u32`
   loop for non-negative values; `Bool::encode` pushes one byte directly without a loop.
4. **Single-pass packed varint encoding and SWAR pre-sizing on decode (`encode_packed`, `merge_repeated`)**:
   - `encode_packed` avoids computing `packed_payload_len` twice: `v.len() < 128` uses a 1-byte
     length placeholder and `128 <= v.len() < 16_384` uses a 2-byte placeholder (valid because
     every varint is `>= 1` byte, so `n >= v.len() >= 128`), patching only when `varint_len(n)`
     exceeds the placeholder; `Fixed32`/`Fixed64` compute `4 * len` / `8 * len` in O(1) and call
     `buf.reserve(n)`.
   - `merge_repeated` pre-sizes packed varint `Vec`s in one SWAR byte scan (`count_varints`, exact
     element count for valid input and bounded by `b.len()` on hostile input) and validates/pre-sizes
     packed `Fixed32`/`Fixed64` payloads upfront (`(b.len() & 3) != 0` / `(b.len() & 7) != 0`).
5. **Fast string/bytes decode and canonical map entry decode (`StringCodec`, `BytesCodec`, `merge_map`)**:
   `StringCodec::merge` and `BytesCodec::merge` construct directly with `s.to_owned()` /
   `b.to_vec()` when the destination has zero capacity (avoiding an extra clear + reserve check on
   freshly decoded messages); `merge_map` matches canonical key-then-value tag order inline before
   falling back to the general entry loop.
6. **Generated code inlining and specialized `merge_from` (`akio-protobuf-build`)**:
   adds `#[inline]` on `encode_raw`, `encoded_len`, `merge_field`, and generated `merge_from` for
   small messages (`<= 6` fields, e.g. `Point`, `Feature`, well-known types, gRPC reflection
   messages) so nested message encode/decode inlines end to end; `#[inline]` on `Message` trait
   helpers and `#[cold]` on `UnknownFields::merge_field`.
7. **Single-buffer gRPC protobuf framing (`akio-grpc::Sink::send_message`, `ClientSink::send_message`)**:
   encodes uncompressed protobuf responses directly into `st.scratch` after the 5-byte gRPC frame
   header and patches the length in place, eliminating the intermediate `codec::encode` `Vec`
   allocation and copy.

*(Note: an intermediate prototype `df3e4b50` had moved multi-byte varint encoding and SWAR varint
decoding into non-inlined helpers and kept `v.len() > 128` on a double-pass scan, which regressed
`echo_64` encode and `packed_int32_256` encode/decode; `162ff054` fixed all three before this
clean run.)*

## Results

### Suite 1: `pb-bench` encode (ns/op, lower is better, median of 5 alternating rounds on CPU 2)

| Case | Size | `before` | `after` | `prost 0.13` | `after / before` | Per-round `a/b` | `after / prost` |
|---|---:|---:|---:|---:|---:|---|---:|
| `point` (2 varints) | 17 B | 11.58 (±1.7%) | **6.89** (±2.3%) | 19.62 (±24.0%) | **0.595×** (−40.5%) | 0.587–0.612 | **0.351×** (2.85× faster) |
| `feature` (string + msg) | 79 B | 18.38 (±2.0%) | **12.37** (±1.2%) | 27.00 (±0.3%) | **0.673×** (−32.7%) | 0.649–0.682 | **0.458×** (2.18× faster) |
| `all_types` (full mix) | 602 B | 309.33 (±3.5%) | **265.93** (±3.3%) | 517.03 (±0.5%) | **0.860×** (−14.0%) | 0.825–0.921 | **0.514×** (1.94× faster) |
| `echo_64` (gRPC) | 64 B | 11.39 (±1.3%) | **11.56** (±1.9%) | 17.47 (±0.2%) | 1.015× (+1.5%) | 0.982–1.026 | **0.662×** (1.51× faster) |
| `echo_4096` (gRPC) | 4096 B | 88.73 (±1.3%) | **91.61** (±2.3%) | 52.79 (±133.3%) ¹ | 1.032× (+3.2%) | 0.979–1.050 | 1.735× ¹ |
| `packed_int32_256` | 1178 B | 873.82 (±0.8%) | **542.36** (±2.4%) | 1,515.15 (±2.8%) | **0.621×** (−37.9%) | 0.611–0.641 | **0.358×** (2.79× faster) |
| `packed_double_64` | 515 B | 44.56 (±0.3%) | **44.33** (±6.7%) | 44.77 (±6.5%) | 0.995× (−0.5%) | 0.989–1.124 | **0.990×** (parity) |

### Suite 1: `pb-bench` decode (ns/op, lower is better, median of 5 alternating rounds on CPU 2)

| Case | Size | `before` | `after` | `prost 0.13` | `after / before` | Per-round `a/b` | `after / prost` |
|---|---:|---:|---:|---:|---:|---|---:|
| `point` (2 varints) | 17 B | 17.85 (±0.6%) | **9.66** (±1.0%) | 11.81 (±0.3%) | **0.541×** (−45.9%) | 0.536–0.547 | **0.818×** (1.22× faster) |
| `feature` (string + msg) | 79 B | 45.38 (±1.8%) | **34.13** (±0.3%) | 46.52 (±0.2%) | **0.752×** (−24.8%) | 0.743–0.768 | **0.734×** (1.36× faster) |
| `all_types` (full mix) | 602 B | 1,470.22 (±5.9%) | **1,225.31** (±6.9%) | 1,629.09 (±4.7%) | **0.833×** (−16.7%) | 0.833–0.849 | **0.752×** (1.33× faster) |
| `echo_64` (gRPC) | 64 B | 55.66 (±0.4%) | **37.52** (±5.0%) | 70.60 (±1.6%) | **0.674×** (−32.6%) | 0.661–0.724 | **0.531×** (1.88× faster) |
| `echo_4096` (gRPC) | 4096 B | 157.08 (±7.4%) | **127.65** (±1.2%) | 949.69 (±0.9%) | **0.813×** (−18.7%) | 0.744–0.857 | **0.134×** (7.44× faster) |
| `packed_int32_256` | 1178 B | 838.45 (±2.2%) | **623.83** (±0.6%) | 768.84 (±0.4%) | **0.744×** (−25.6%) | 0.738–0.772 | **0.811×** (1.23× faster) |
| `packed_double_64` | 515 B | 61.57 (±0.5%) | **59.72** (±1.2%) | 159.07 (±4.4%) | **0.970×** (−3.0%) | 0.955–0.985 | **0.375×** (2.66× faster) |

¹ On `echo_4096` encode (copying a 4,072-byte `Vec<u8>` into a reused `Vec<u8>`), both `akio` and
`prost` execute `Vec::extend_from_slice` (`memcpy`) on identical bytes; `prost` ranged from `51.37`
to `192.06 ns` (`±133.3%`, and `50.04–183.91 ns` inside `pb-bench-before`) depending on glibc heap
4 KiB alignment relative to `buf`, whereas `akio` stayed steady at `88.94–93.09 ns`.

### Suite 2: `grpc-bench` protobuf path A/B (epoll, 4 srv / 8 cli, 16 × 64 streams, 5 rounds × 3 s)

| Metric | Case | `before` | `after` | `after / before` | Per-round `a/b` |
|---|---|---:|---:|---:|---|
| Throughput (calls/s) | `pb 64B` | 784,660 (±4.1%) | **785,052** (±5.7%) ² | 1.000× (+0.0%) | 0.962–1.005 |
| Server CPU (ns/call) | `pb 64B` | 4,341 (±3.7%) | **4,226** (±2.3%) | **0.974×** (−2.6%, −115 ns/call) | 0.939–1.025 |
| Throughput (calls/s) | `pb 4096B` | 386,237 (±0.3%) | 383,424 (±0.6%) | 0.993× (−0.7%) | 0.989–1.005 |
| Server CPU (ns/call) | `pb 4096B` | 7,359 (±5.5%) | 7,728 (±6.6%) | 1.050× (+5.0%) | 0.896–1.148 |
| Throughput (calls/s) | `raw 64B` (control) | 786,612 (±0.5%) | 784,708 (±0.5%) | 0.998× (−0.2%) | 0.988–1.005 |
| Server CPU (ns/call) | `raw 64B` (control) | 4,037 (±3.7%) | 4,291 (±2.8%) | 1.063× (+6.3%) | 1.009–1.078 |

² In round 2, both `after` (`696,144`) and `before` (`723,330`) dipped together; the other four
rounds clustered tightly at `783,322–786,092` (`after`) and `781,611–787,357` (`before`).

## Analysis

- **Every decode case now beats `prost 0.13`**, including the two shapes where `before` trailed
  `prost`: `point` flipped from `1.51×` slower than `prost` (`17.85` vs `11.81 ns`) to **`0.818×`**
  (`9.66` vs `11.81 ns`, **−45.9%** vs `before`), and `packed_int32_256` flipped from `1.09×` slower
  (`838.45` vs `768.84 ns`) to **`0.811×`** (`623.83` vs `768.84 ns`, **−25.6%** vs `before`).
  `feature` decode moved from parity (`45.38` vs `46.52 ns`) to **`0.734×`** (`34.13 ns`, **−24.8%**);
  `all_types` decode dropped **−16.7%** (`1,470.22 → 1,225.31 ns`, `0.752× prost`); `echo_64` decode
  dropped **−32.6%** (`55.66 → 37.52 ns`, `0.531× prost`); `echo_4096` decode dropped **−18.7%**
  (`157.08 → 127.65 ns`, `0.134× prost`).
- **Encode gains are largest on varint-heavy and nested messages**: `point` **−40.5%**
  (`11.58 → 6.89 ns`, `0.351× prost`), `packed_int32_256` **−37.9%** (`873.82 → 542.36 ns`,
  `0.358× prost`), `feature` **−32.7%** (`18.38 → 12.37 ns`, `0.458× prost`), and `all_types`
  **−14.0%** (`309.33 → 265.93 ns`, `0.514× prost`). `echo_64` (`11.39 → 11.56 ns`), `echo_4096`
  (`88.73 → 91.61 ns`), and `packed_double_64` (`44.56 → 44.33 ns`) are unchanged within noise.
- **gRPC path**: as established in M15-T15, the 4-thread `akio-grpc` server is client-bound by the
  8-thread driver (~785k calls/s at 64 B, ~385k calls/s at 4096 B), so codec wins show in server
  CPU rather than wall-clock rate. On `pb 64B`, server CPU dropped from `4,341` to `4,226 ns/call`
  (`−115 ns/call`, `0.974×`), bringing `pb 64B` server CPU down to the level of `raw 64B`
  (`4,291 ns/call`). On `pb 4096B`, protobuf work is ~3% of total server CPU (`~220 ns` out of
  `~7,500 ns`), below the `±5–7%` `/proc` tick sampling spread of a 3 s run.
- **Not measured**: JSON and text-format codecs (`akio-protobuf::json`, `akio-protobuf::text`),
  dynamic reflection (`akio-protobuf::reflect`), proto2 groups / unknown-field preservation on large
  messages, and `akio-protobuf-build` code-generation time.
