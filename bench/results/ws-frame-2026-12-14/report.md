# WebSocket frame parsing, masking and UTF-8 validation (M15-T14)

Measured and optimized on **2026-12-14** on `gpu51` (AMD Ryzen 7 7800X3D, 8C/16T, `sse2 ssse3 sse4_1 avx2 avx512f`, Linux `7.0.0-44-generic`) under `/root/akio-bench/quiet.sh run`.

## 1. Motivation and baseline findings

The DEV-PLAN section 4 row for WebSocket (HTTP/1, HTTP/2, HTTP/3) was `benchmarked: yes`, `optimized: partial`, with the remaining item:

> No micro-bench of frame parsing, masking and UTF-8 validation; no pass on them.

Building a deterministic micro-benchmark (`crates/akio-ws/examples/ws-frame-bench.rs`) covering frame parsing, masking (small/medium/large, unaligned slices, non-zero `mask_pos`), and UTF-8 validation (ASCII, multi-byte, mixed, fragmented/incremental, invalid) immediately exposed five structural costs in `akio-ws::protocol`:

1. **Two passes on masked ASCII text decoding (`whole_message`)**: `unmask_copy` read the masked payload, XORed 8 bytes at a time, and wrote `mbuf`; then `emit_data` called `std::str::from_utf8` and scanned `mbuf` a second time. For 64 KiB ASCII text, decoding took 2,040 ns (30.6 GiB/s) vs 934 ns for binary; for batched 64 B ASCII text (`echo-ws-pipeline`), 7.66 ns/frame vs 4.24 ns/frame for binary.
2. **Scalar/byte-wise multi-byte UTF-8 (`std::str::from_utf8`)**: `std::str::from_utf8` drops out of its 8-byte ASCII loop on every non-ASCII byte. Multi-byte UTF-8 (CJK, Cyrillic, European, emoji) validated at only **2.3 GiB/s** (26.9 µs for 64 KiB), cutting end-to-end 4 KiB UTF-8 WebSocket echo throughput nearly in half compared to 4 KiB ASCII echo (1.08M vs 1.94M msg/s).
3. **Two passes on masking during encode and fragmented decode**: `encode_frame_masked` and `Decoder::append` called `extend_from_slice` followed by in-place `unmask`, touching the buffer twice; `whole_message` also zero-filled `mbuf` (`buf.resize(len, 0)`) on growth before immediately overwriting it.
4. **Double UTF-8 validation on fragmented text**: `Decoder::append` validated every chunk incrementally with `std::str::from_utf8(&p.buf[p.valid..])`, and then `Decoder::finish_frame` called `emit_data` which re-validated the entire assembled message from byte 0 — up to 4 passes over fragmented masked text.
5. **General-path overhead on medium frames (126–65,535 B) and Ping/Pong control frames**: medium frames fell through to `header_len` + `parse_header`, and Ping/Pong frames went through the full `State::Header -> self.hdr -> start_frame -> State::Payload -> self.control -> unmask -> finish_frame` state machine (24.4 ns per 16 B Ping).

## 2. Changes (`f1438441` → `cbf0536e`)

`akio-ws` remains **`#![forbid(unsafe_code)]`**. Following ADR-225, the SIMD and unchecked-UTF-8 primitives live in `akio-buf::scan::ws` (`#[doc(hidden)]`, under `akio-buf::scan` which already holds `#![allow(unsafe_code)]`), with safe portable SWAR fallbacks and runtime feature detection (`is_x86_feature_detected!`):

- **SIMD masking & unmasking (`akio-buf::scan::ws`)**:
  - `unmask_in_place`, `unmask_copy`, `unmask_extend`, `unmask_into_vec`: on x86_64, 4× unrolled AVX2 (128 B/iter + 32 B/iter) for `len >= 256`, inline SSE2 (16 B/iter) for `< 256` and tails, then `u64` / `u32` / byte tail. On aarch64/portable/Miri, 4× unrolled `u64` SWAR.
  - `unmask_extend` and `unmask_into_vec` write directly into `Vec` spare capacity without zero-filling first; reusable message buffers clamp growth to `KEEP_BUF` (64 KiB) when `len <= KEEP_BUF` so 40 KiB → 64 KiB messages do not overshoot `KEEP_BUF` and thrash the allocator.
  - **Threshold note**: an initial pass dispatched AVX2 at `len >= 64`, which added ~1.3 ns of non-inlined call + `vzeroupper` overhead on 64–125 B binary frames (`parse_srv_bin_batch64_64b` 0.75×). Raising the AVX2 threshold to `256` bytes kept 16–125 B frames inline in SSE2 while keeping full AVX2 throughput for `>= 256` B.
- **Fused single-pass unmask + ASCII check (`unmask_into_vec_text`, `unmask_extend_ascii`)**:
  - Accumulates `or_acc |= xored` across every AVX2/SSE2 vector (or `u128` SWAR on portable/aarch64) during the unmask pass. When the high bit of `or_acc` is 0, the output is proven ASCII and returned as `&str` in **zero extra passes**.
- **Keiser-Lemire SIMD UTF-8 validation (`utf8_text`, `utf8_valid_prefix`)**:
  - AVX2 (32 B/iter lookup-table validation via `vpshufb` + cross-lane `vperm2i128`/`vpalignr` + `vpsubusb`, with a 128 B/iter 4×-unrolled ASCII fast-skip when on a complete codepoint boundary) for `len >= 32`.
  - SSSE3 (16 B/iter) for 16–31 B or CPUs without AVX2; `std::str::from_utf8` for `< 16` B and portable/aarch64/Miri.
  - Also added AVX2 128 B/iter fast path to `akio_buf::scan::ascii_prefix`.
- **Single-pass incremental UTF-8 (`Utf8Buf`)**:
  - Encapsulates `(buf: Vec<u8>, valid: usize)` with private fields so `buf[..valid]` is valid complete UTF-8 by invariant. `push_chunk` unmasks and validates ASCII in one pass (or runs SIMD `utf8_valid_prefix` on non-ASCII/split codepoints), and `finish` returns `&str` in O(1) without re-scanning.
- **Frame decoding & encoding fast paths (`crates/akio-ws/src/protocol.rs`)**:
  - Tight inner loop in `Decoder::decode_ref` for consecutive whole frames; direct fast paths for medium frames (126–65,535 B, server masked and client unmasked) and whole Ping/Pong control frames (`whole_control`, unmasking into a stack `[u8; 125]` buffer, including when interleaved with fragmented data messages).
  - Single-pass `encode_frame_masked` via `out.reserve(n + payload.len())` + `unmask_extend`.

## 3. Verification and safety (Rule 22)

- Native x86_64 tests on `gpu51` (`raw/run-x86-test.log`): all 22 `akio-buf` tests, all 58 `akio-ws` lib tests (including `fuzzing::tests::replay_corpora`), all 14 `akio-ws` client integration tests, `http1_httparse`, and doctests passed.
- Explicit Rule 22 coverage: `unmask_all_lengths_alignments_and_positions` tests every length `0..=260` plus large boundaries, unaligned offsets, and `mask_pos` `0..=5` on both the SIMD path and the portable fallback; `utf8_validation_matches_std_exhaustively` tests all 256 1-byte values, all 65,536 2-byte pairs, and all RFC 3629 3/4-byte boundary/overlong/surrogate/`>U+10FFFF`/truncated sequences across lane/block boundaries `0..=67`; `x86_ssse3_and_avx2_ascii_paths_directly` exercises SSSE3 directly on AVX2 CPUs.
- `cargo clippy -p akio-buf -p akio-ws --all-targets -- -D warnings` passed cleanly on both x86_64 Linux and macOS aarch64.
- `python3 tools/unsafe-inventory.py --check` passed (`akio-ws`: 0 unsafe; `akio-buf`: 63 blocks, 11 `unsafe fn`, 2 `unsafe impl`, all documented and recorded in `docs/unsafe-review.md`).

## 4. Part A: Micro-benchmark A/B (`gpu51`, CPU 2)

5 alternating rounds (`before` `f1438441`, `sha256: 689058f4...` vs `after` `cbf0536e`, `sha256: 74633b3d...`), `--min-ms 150` per case, median ns/op and median of per-round speedups (`before / after`, higher is faster, with min–max across the 5 rounds).

### Frame parsing

| Case | Payload | `before` (ns/op) | `after` (ns/op) | Speedup (min–max) | `after` (MiB/s) |
|---|---:|---:|---:|---:|---:|
| `parse_srv_bin_16` | 16 B | 6.04 | 6.92 | 0.88× (0.86–0.98×) | 2,205.6 |
| `parse_srv_bin_64` | 64 B | 6.76 | 7.61 | 0.91× (0.87–0.93×) | 8,022.5 |
| `parse_srv_bin_125` | 125 B | 8.83 | 9.54 | 0.92× (0.92–0.94×) | 12,497.3 |
| `parse_srv_bin_1k` | 1 KiB | 21.20 | 13.30 | **1.59×** (1.57–1.70×) | 73,427.3 |
| `parse_srv_bin_16k` | 16 KiB | 234.49 | 173.49 | **1.40×** (1.27–1.49×) | 90,062.2 |
| `parse_srv_bin_64k` | 64 KiB | 934.37 | 882.59 | **1.06×** (1.05–1.09×) | 70,814.1 |
| `parse_srv_bin_batch64_16b` | 16 B × 64 | 3.38 | 3.35 | 1.01× (0.96–1.02×) | 4,558.9 |
| `parse_srv_bin_batch64_64b` | 64 B × 64 | 4.24 | 4.57 | 0.93× (0.89–0.95×) | 13,343.6 |
| `parse_cli_bin_64` | 64 B | 5.51 | 3.66 | **1.50×** (1.50–1.51×) | 16,667.9 |
| `parse_cli_bin_1k` | 1 KiB | 5.75 | 4.02 | **1.43×** (1.41–1.44×) | 243,138.0 |
| `parse_cli_bin_64k` | 64 KiB | 5.52 | 5.43 | 1.01× (1.00–1.04×) | 11,501,295.9 |
| `parse_srv_frag_8x1k` | 8×1 KiB + Ping | 385.25 | 275.18 | **1.40×** (1.39–1.45×) | 28,390.1 |
| `parse_srv_split_7b_64b` | 64 B (7 B reads) | 161.01 | 152.67 | **1.05×** (1.04–1.07×) | 399.8 |
| `parse_srv_ctrl_ping_16b` | 16 B Ping | 24.38 | 7.04 | **3.47×** (3.41–3.57×) | 2,168.0 |

*Note on 16–125 B single binary frames (`0.88–0.93×`, +0.3–0.9 ns)*: adding the `whole_control` and medium-frame checks in `decode_ref` adds 1–2 cycles on a lone short binary frame (~6 ns total), while batched 16 B binary stays level (`1.01×`), batched 64 B ASCII text gains **1.50×**, client frames gain **1.43–1.50×**, Ping gains **3.47×**, and `>= 1 KiB` masked binary gains **1.06–1.59×**.

### Masking (`encode_frame_masked`, unaligned offsets, split `mask_pos`)

| Case | Payload | `before` (ns/op) | `after` (ns/op) | Speedup (min–max) | `after` (MiB/s) |
|---|---:|---:|---:|---:|---:|
| `mask_enc_7` | 7 B | 11.81 | 11.66 | 1.01× (1.01–1.02×) | 572.8 |
| `mask_enc_16` | 16 B | 11.89 | 11.69 | 1.02× (0.96–1.02×) | 1,305.2 |
| `mask_enc_64` | 64 B | 13.11 | 12.06 | **1.09×** (1.08–1.10×) | 5,063.0 |
| `mask_enc_125` | 125 B | 16.39 | 13.31 | **1.23×** (1.23–1.25×) | 8,959.2 |
| `mask_enc_1k` | 1 KiB | 33.05 | 25.04 | **1.32×** (1.32–1.44×) | 38,996.6 |
| `mask_enc_4k` | 4 KiB | 146.16 | 45.51 | **3.21×** (3.18–3.22×) | 85,825.6 |
| `mask_enc_64k` | 64 KiB | 2,262.65 | 938.39 | **2.41×** (2.37–2.44×) | 66,603.4 |
| `mask_enc_256k` | 256 KiB | 60,461.97 | 3,874.74 | **15.61×** (15.60–15.61×) | 64,520.4 |
| `mask_enc_unaligned_off1_4k` | 4 KiB (off +1) | 101.80 | 59.32 | **1.72×** (1.64–2.22×) | 65,847.1 |
| `mask_enc_unaligned_off3_4k` | 4 KiB (off +3) | 101.67 | 59.91 | **1.69×** (1.67–2.22×) | 65,205.2 |
| `mask_enc_unaligned_off7_64k` | 64 KiB (off +7) | 2,251.35 | 1,074.45 | **2.10×** (1.48–2.70×) | 58,169.1 |
| `mask_dec_unaligned_off1_4k` | 4 KiB (off +1) | 59.09 | 38.78 | **1.52×** (1.51–1.86×) | 100,726.7 |
| `mask_dec_unaligned_off3_64k` | 64 KiB (off +3) | 936.96 | 882.51 | **1.06×** (1.05–1.07×) | 70,820.5 |
| `mask_dec_split_pos_4k` | 4 KiB (503 B chunks) | 255.03 | 195.05 | **1.31×** (1.28–1.37×) | 20,027.1 |

*Note on `mask_enc_256k` (15.61×)*: at 256 KiB, `before` triggered glibc/store-forwarding stalls across its separate `memcpy` (`extend_from_slice`) + in-place `u64` read-modify-write XOR pass, whereas `after` streams in a single AVX2 pass straight into spare capacity at 64.5 GiB/s.

### UTF-8 validation (unmasked, fused masked, multi-byte, incremental, invalid)

| Case | Payload | `before` (ns/op) | `after` (ns/op) | Speedup (min–max) | `after` (MiB/s) |
|---|---:|---:|---:|---:|---:|
| `utf8_cli_ascii_64` | 64 B ASCII | 12.31 | 9.82 | **1.25×** (1.25–1.25×) | 6,215.7 |
| `utf8_cli_ascii_1k` | 1 KiB ASCII | 26.27 | 12.96 | **2.03×** (1.98–2.08×) | 75,359.4 |
| `utf8_cli_ascii_16k` | 16 KiB ASCII | 249.00 | 93.38 | **2.66×** (2.58–2.78×) | 167,324.1 |
| `utf8_cli_ascii_64k` | 64 KiB ASCII | 1,010.90 | 440.10 | **2.30×** (2.29–2.44×) | 142,014.0 |
| `utf8_cli_multibyte_64` | 64 B UTF-8 | 32.29 | 11.18 | **2.89×** (2.71–2.91×) | 5,459.6 |
| `utf8_cli_multibyte_1k` | 1 KiB UTF-8 | 440.18 | 52.39 | **8.39×** (7.95–8.51×) | 18,641.2 |
| `utf8_cli_multibyte_16k` | 16 KiB UTF-8 | 6,939.01 | 695.64 | **9.95×** (9.17–10.01×) | 22,461.3 |
| `utf8_cli_multibyte_64k` | 64 KiB UTF-8 | 26,857.11 | 2,780.66 | **9.71×** (9.38–10.17×) | 22,476.7 |
| `utf8_cli_mixed_4k` | 4 KiB mixed JSON | 688.39 | 169.26 | **4.06×** (4.02–4.16×) | 23,078.3 |
| `utf8_srv_ascii_64` | 64 B masked ASCII | 9.95 | 7.68 | **1.30×** (1.29–1.30×) | 7,942.4 |
| `utf8_srv_ascii_125` | 125 B masked ASCII | 14.77 | 10.46 | **1.41×** (1.41–1.42×) | 11,400.1 |
| `utf8_srv_ascii_1k` | 1 KiB masked ASCII | 37.99 | 14.12 | **2.70×** (2.64–2.74×) | 69,175.1 |
| `utf8_srv_ascii_16k` | 16 KiB masked ASCII | 452.78 | 173.67 | **2.64×** (2.52–2.70×) | 89,969.2 |
| `utf8_srv_ascii_64k` | 64 KiB masked ASCII | 2,040.09 | 889.13 | **2.29×** (2.12–2.35×) | 70,293.6 |
| `utf8_srv_ascii_batch64_64b` | 64×64 B masked ASCII | 7.66 | 5.12 | **1.50×** (1.49–1.52×) | 11,922.6 |
| `utf8_srv_multibyte_64` | 64 B masked UTF-8 | 32.63 | 15.66 | **2.08×** (2.03–2.14×) | 3,897.6 |
| `utf8_srv_multibyte_1k` | 1 KiB masked UTF-8 | 475.29 | 61.98 | **7.72×** (7.09–8.06×) | 15,756.8 |
| `utf8_srv_multibyte_16k` | 16 KiB masked UTF-8 | 7,323.89 | 825.60 | **8.87×** (8.30–9.62×) | 18,925.7 |
| `utf8_srv_multibyte_64k` | 64 KiB masked UTF-8 | 29,326.48 | 3,633.18 | **8.08×** (7.73–8.85×) | 17,202.6 |
| `utf8_srv_frag_ascii_8x4k` | 8×4 KiB frag ASCII | 2,185.44 | 661.01 | **3.31×** (2.67–3.69×) | 47,276.3 |
| `utf8_srv_frag_multibyte_split` | 8 KiB mid-char frag | 7,179.71 | 785.41 | **9.18×** (8.50–10.18×) | 9,947.0 |
| `utf8_cli_invalid_late_16k` | 16 KiB late invalid | 259.19 | 93.64 | **2.78×** (2.71–2.83×) | 166,863.1 |

Key highlights:
- **Fused masked ASCII decode matches binary speed**: `utf8_srv_ascii_16k` (173.67 ns, 90.0 GiB/s) and `utf8_srv_ascii_64k` (889.13 ns, 70.3 GiB/s) are within **0.7%** of `parse_srv_bin_16k` (173.49 ns) and `parse_srv_bin_64k` (882.59 ns) — UTF-8 validation on masked ASCII text is now effectively **free**.
- **Multi-byte UTF-8**: **8.4–9.95× faster** unmasked (22.5 GiB/s) and **7.7–8.9× faster** masked (17.2–18.9 GiB/s), with mixed JSON at **4.06×** (23.1 GiB/s).
- **Fragmented text**: eliminating double UTF-8 validation + double unmasking yields **3.31×** on 8×4 KiB ASCII and **9.18×** on mid-codepoint split multi-byte UTF-8.

## 5. Part B: End-to-end WebSocket echo sanity A/B (`gpu51`)

5 alternating rounds × 4 s each, 64 connections, server pinned to CPUs 0–3 (4 event-loop threads), client pinned to CPUs 4–7,12–15 (4 threads). Median msg/s, median of per-round ratios (`after / before`, higher is faster), and median server CPU (`µs/msg`, lower is better).

| Case | Backend | `before` (msg/s) | `after` (msg/s) | Throughput ratio (min–max) | `before` CPU (µs/msg) | `after` CPU (µs/msg) | CPU ratio |
|---|---|---:|---:|---:|---:|---:|---:|
| `echo_text_64b_p16_epoll` | epoll | 10,580,429 | 10,618,136 | 0.978× (0.935–1.012×) | 0.3565 | 0.3552 | 0.997× |
| `echo_text_64b_p16_uring` | io_uring | 10,984,860 | 10,812,488 | 0.993× (0.892–1.057×) | 0.3384 | 0.3381 | 0.990× |
| `echo_text_4k_p4_epoll` | epoll | 1,941,550 | 2,041,859 | **1.046×** (1.034–1.108×) | 1.9381 | 1.8398 | **0.951×** |
| `echo_utf8_4k_p4_epoll` | epoll | 1,083,167 | 1,827,301 | **1.685×** (1.658–1.845×) | 3.4390 | 2.0633 | **0.600×** |
| `echo_bin_16k_p4_epoll` | epoll | 635,414 | 647,541 | 1.011× (0.970–1.102×) | 5.4732 | 5.3536 | 0.978× |

- **4 KiB multi-byte UTF-8 echo**: **+68.5% throughput** (1.08M → 1.83M msg/s, 7.14 GiB/s) and **−40.0% server CPU per message** (3.44 → 2.06 µs/msg).
- **4 KiB ASCII text echo**: **+4.6% throughput** across every round (1.94M → 2.04M msg/s, 7.98 GiB/s) and **−4.9% server CPU per message**.
- **16 KiB binary echo**: **+1.1% throughput**, **−2.2% server CPU** (loopback TCP memory copy dominates at 10.1 GiB/s).
- **64 B pipelined text echo (epoll & io_uring)**: level within noise (`0.978–0.993×` throughput, `0.990–0.997×` server CPU) — as ADR-244 established, 64 B echo is ~94% kernel TCP/socket work and client-limited in this 4-thread setup, while the decode kernel itself (`utf8_srv_ascii_batch64_64b`) is **1.50× faster** (`7.66 → 5.12 ns/frame`).

## 6. What remains

- **aarch64 NEON multi-byte UTF-8**: aarch64 uses safe `u128` SWAR for fused unmask + ASCII (which auto-vectorizes to NEON `eor`/`orr`, giving 1.35–2.56× on masked encode/ASCII/fragmented cases) and falls back to `std::str::from_utf8` for multi-byte UTF-8. An aarch64 NEON Keiser-Lemire path (using `vqtbl1q_u8`) can be added inside `akio-buf::scan::ws` if aarch64 multi-byte UTF-8 ever shows up in profiles.
- **HTTP/2 and HTTP/3 WebSocket framing**: RFC 8441 (H2) and RFC 9220 (H3) WebSocket sessions run through the exact same `akio_ws::protocol::Decoder` and `encode_frame` / `encode_frame_masked` paths, so they inherit every frame-parsing, masking, and UTF-8 speedup automatically.
