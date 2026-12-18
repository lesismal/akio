# M15-T48: LZ4 and Snappy codecs (Kafka, Pulsar) (ADR-204, akit A330)

**Status: measured and reported ([report.md](report.md)); `gpu51` cleaned ([raw/host-after-clean.txt](raw/host-after-clean.txt)).** This file is the method and the reproduction; findings and numbers live in [report.md](report.md).

## What is compared

The DEV-PLAN row (section 4): **LZ4 and Snappy codecs (Kafka, Pulsar)** in `akio-lz4` and `akio-snappy` (ADR-204, akit A330).

- **LZ4 frame (`lz4-frame`, Kafka)**: independent 64 KiB blocks, header checksum only, no block/content checksum, no content size (`akio_lz4::compress_frame` / `decompress_frame` vs C `liblz4` 1.10.0 via `lz4-sys` `LZ4F_*` and pure-safe `lz4_flex` 0.11.7 `FrameEncoder` / `FrameDecoder`).
- **LZ4 raw block (`lz4-block`, Pulsar)**: raw LZ4 block without size prefix (`akio_lz4::compress_block` / `decompress_block` vs `liblz4` `LZ4_compress_default` / `LZ4_decompress_safe` and `lz4_flex::block::{compress, decompress}`).
- **Snappy raw (`snappy-raw`, Pulsar)**: raw Snappy (`akio_snappy::compress` / `decompress` vs `snap` 1.1.2 `snap::raw::{Encoder, Decoder}`).
- **Snappy xerial (`snappy-xerial`, Kafka)**: 32 KiB xerial framing (`akio_snappy::compress_xerial` / `decompress_any` vs `snap::raw` wrapped in the same 32 KiB xerial loop, as `snap` has no built-in xerial framing).
- **Same-run A/B (`base` vs `akio`)**: `base` = `c2e27e561` (the unmodified `akio-lz4` and `akio-snappy` on `main`), built with the identical `tools/codec-bench` source from `cur`; `akio` = `b55f1e509`, the branch tree with safe-Rust (`#![forbid(unsafe_code)]`, zero-dependency) optimizations.

## Corpus

Built on the host via `HTTP=0 KAFKA=1 SILESIA=1 tools/codec-bench/corpus.sh`:

- `kafka-16k.json` (16,384 B): Kafka default `batch.size`, deterministic structured JSON log records.
- `kafka-64k.json` (65,536 B): 1 LZ4 frame block / 1 Snappy raw fragment / 2 xerial blocks.
- `kafka-1m.json` (1,048,576 B): Kafka default `message.max.bytes`, multi-block (16 × 64 KiB LZ4 blocks, 32 × 32 KiB xerial blocks).
- `silesia.tar` (211,957,760 B): full Silesia corpus tar.

## Method and hygiene

- Resumable split runner (`run.sh` → `go.sh` → `window.sh` → `driver.sh` → `row.sh`) running under `/root/akio-bench/quiet.sh run`, pinned to CPUs 2-9 (`taskset -c 2-9`), 7 rotating rounds.
- Each row is its own short process (`BENCH_WARMUP_MS=40`, `BENCH_MS=350` for Kafka batches; 1 warm-up call, `BENCH_MS=400` for `silesia.tar`) measuring throughput in decimal MB/s (`10^6` B/s) and process CPU µs/MB from `/proc/self/task/*/schedstat`.
- Each row records `quiet.state`, `fit-llm.service`, `qwen4.service`, `strata` CPU (ms/s), other processes' CPU (ms/s), `CONTENDED`, and `CONTENDED_lost`. CONTENDED and CONTENDED_lost rows remain in `raw/rows.tsv` and are excluded from medians and ratios.

## Reproduce

```sh
bench/results/lz4-snappy-2026-12-17/tools/run.sh 7
bench/results/lz4-snappy-2026-12-17/tools/run.sh fetch
bench/results/lz4-snappy-2026-12-17/tools/run.sh clean
```
