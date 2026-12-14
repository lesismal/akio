# Protobuf runtime optimization (M15-T16)

**Status: measured 2026-12-15 on `gpu51` under `quiet.sh run`.** The figures, provenance, and
analysis are in [report.md](report.md) and summarized in
[docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md) and
[docs/BENCHMARKS.zh-CN.md](../../../docs/BENCHMARKS.zh-CN.md).

## What is measured

Same-run alternating before/after A/B (`main` `122bfb34` vs `162ff054`) on two suites inside one
`quiet.sh run` window:

1. **`pb-bench` (`tools/protobuf-test/examples/pb-bench.rs`, pinned to CPU 2)**: encode and decode
   latency (ns/op) of `akio-protobuf` before vs after alongside `prost 0.13` in the same process
   across 7 message shapes:
   - `point` (`17 B`): 2 `int32` varints (`Point` from `routeguide`, one positive + one negative).
   - `feature` (`79 B`): string + nested `Point` (`Feature` from `routeguide`).
   - `all_types` (`602 B`): all scalar types, `string`, `bytes`, `enum`, nested message, repeated
     scalars/strings/messages, `map<string, int32>`, and `oneof`.
   - `echo_64` (`64 B`) and `echo_4096` (`4096 B`): `bench.EchoMessage` matching the gRPC harness
     (`uint64 id`, `int64 timestamp`, `string tag`, `bytes payload`).
   - `packed_int32_256` (`1178 B`): 256 mixed positive/negative packed `int32` varints.
   - `packed_double_64` (`515 B`): 64 packed `double` (`fixed64`) elements.
2. **`grpc-bench` (`crates/akio-grpc/examples/grpc-bench.rs`, epoll, 4 server threads on CPUs
   `0–3`, 8 client threads on CPUs `4–7,12–15`, CPUs `8–11` idle)**: unary gRPC throughput
   (`calls/s`) and server CPU per call (`ns/call` from `/proc/<server_pid>/stat`) on `pb 64B`,
   `pb 4096B`, and `raw 64B` (control), 16 connections × 64 concurrent streams, 5 rounds × 3 s
   after 1 s warm-up, fresh server per run, constant client binary (`after`).

Both `before` and `after` compile the exact same `pb-bench.rs` and `grpc-bench.rs` harnesses; only
`crates/akio-protobuf/src`, `crates/akio-protobuf-build/src`, and `crates/akio-grpc/src` differ
between `before` (`122bfb34`) and `after` (`162ff054`).

## Reproduce

One command from the working machine to the benchmark host (`gpu51`, `192.168.1.3`, `DIR=/root/t16`):

```sh
bench/results/protobuf-2026-12-15/tools/run.sh 5 3
bench/results/protobuf-2026-12-15/tools/run.sh clean   # frees /root/t16 on the host (rule 19)
```

## Raw files

- `raw/rows.tsv`: 270 TSV rows (`suite`, `case`, `variant`, `round`, `value`), 0 `FAILED`.
- `raw/run.log`: full `quiet.sh run` window output with binary `sha256sum`s, per-round load
  averages, and raw call counts.
- `raw/env.txt`: host kernel, CPU, `rustc` version, load average, and disk space.
- `raw/summary.md`: median tables and `after/before` / `after/prost` ratios.
