# WebSocket frame parsing, masking and UTF-8 validation (M15-T14)

**Status: benchmarked and optimized 2026-12-14 on `gpu51` under `quiet.sh run`.** The full
analysis, tables, and notes are in [report.md](report.md); they are summarized in the
"WebSocket frame parsing, masking and UTF-8 validation" section of
[docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md).

## What is measured

Same-run alternating 5-round A/B on `gpu51` (AMD Ryzen 7 7800X3D, Linux 7.0.0-44-generic,
`quiet.sh run`) comparing:
- `before` (`f1438441`, `sha256: 689058f4...`): baseline `akio-ws::protocol` (`u64` SWAR unmask,
  two-pass `encode_frame_masked` and `Decoder::append`, `std::str::from_utf8` on whole and
  re-validated fragmented text messages, general-path control frames).
- `after` (`cbf0536e`, `sha256: 74633b3d...`): `akio-buf::scan::ws` SIMD kernels (AVX2 / SSE2
  masking, fused single-pass unmask + ASCII check, Keiser-Lemire AVX2 / SSSE3 multi-byte UTF-8
  validation with 128-byte ASCII fast-skip, `Utf8Buf` single-pass incremental UTF-8 assembly)
  and `akio-ws::protocol` medium-frame / Ping-Pong fast paths (`akio-ws` stays
  `#![forbid(unsafe_code)]`).

1. **Part A — Micro-benchmark (`ws-frame-bench micro`, CPU 2, 5 alternating rounds, `--min-ms 150`)**:
   - **Frame parsing** (14 cases): server masked binary 16 B–64 KiB, batched 64×16 B / 64×64 B,
     client unmasked binary 64 B–64 KiB, 8×1 KiB fragmented + interleaved Ping, 7 B split reads,
     16 B Ping control frames.
   - **Masking** (14 cases): `encode_frame_masked` 7 B–256 KiB, unaligned source offsets (1, 3, 7),
     unaligned wire offsets (1, 3), and split chunks exercising non-zero `mask_pos` (1, 2, 3).
   - **UTF-8 validation** (20 cases): unmasked ASCII 64 B–64 KiB, unmasked multi-byte UTF-8
     (CJK + European + emoji) 64 B–64 KiB, mixed 4 KiB JSON, masked server ASCII 64 B–64 KiB,
     batched 64×64 B masked ASCII (`echo-ws-pipeline` decode path), masked multi-byte 64 B–64 KiB,
     fragmented ASCII (8×4 KiB), mid-codepoint split fragmented multi-byte (~8 KiB), and late
     invalid UTF-8 rejection (16 KiB).
2. **Part B — End-to-end WebSocket echo sanity (`ws-frame-bench echo-server` / `echo-client`, 5
   alternating rounds × 4 s, server CPUs 0–3, client CPUs 4–7,12–15, 64 connections)**:
   - `echo_text_64b_p16_epoll` and `echo_text_64b_p16_uring` (64 B ASCII text, pipeline 16)
   - `echo_text_4k_p4_epoll` (4 KiB ASCII text, pipeline 4)
   - `echo_utf8_4k_p4_epoll` (4 KiB multi-byte UTF-8 text, pipeline 4)
   - `echo_bin_16k_p4_epoll` (16 KiB binary, pipeline 4)

## Reproduce

From the working machine to `gpu51` (`192.168.1.3`, `root`, key `~/.ssh/id_ed25519_llm51`;
`DIR=/root/t14`):

```sh
bench/results/ws-frame-2026-12-14/tools/run.sh 5 4 150
bench/results/ws-frame-2026-12-14/tools/run.sh clean
```

## Raw files

- `raw/raw-micro-ab.tsv`: Part A (5 alternating rounds × 48 cases × 2 variants).
- `raw/raw-echo-ab.tsv`: Part B (5 alternating rounds × 5 echo cases × 2 variants).
- `raw/run-build.log`, `raw/run-x86-test.log`: native x86_64 test & clippy run + release builds.
- `raw/run.log`, `raw/run-echo.log`, `raw/run-detail.log`: window logs and per-case details.
- `raw/env.txt`: host kernel, CPU model, ISA flags, load average, and disk usage.
