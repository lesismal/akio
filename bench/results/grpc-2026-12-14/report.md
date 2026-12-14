# gRPC server against tonic and grpc-go (M15-T15)

Measured 2026-12-14 on the benchmark host (`gpu51`, `192.168.1.3`) under `/root/akio-bench/quiet.sh
run`, one job in one window (`2026-12-14T06:45:35Z`–`06:53:54Z` by the host clock): AMD Ryzen 7
7800X3D (8 cores / 16 threads), Linux 7.0.0-44-generic, 61 GiB RAM, Rust 1.100.0 (`0ef1bc386`), Go
1.27.4. `gnome-remote-desktop.service` and `fit-llm.service` were stopped and the power profile was
set to `performance` for the window (all restored on exit). Load average was `1.31 0.75 1.03` at
window start (tail of the build just before the window) and `7.68 6.50 3.89` at window end (the
benchmark's own 4 server and 8 client threads).

Server pinned to CPUs `0–3` (4 I/O threads / worker threads / `GOMAXPROCS=4`); client pinned to CPUs
`4–7` and `12–15` (8 client threads; CPUs `8–11`, the SMT siblings of the server cores, stay idle),
matching the campaign pinning. 16 HTTP/2 connections × 64 concurrent unary streams (1,024 calls in
flight), 1 s warm-up under full load + 4 s timed window, 5 rounds per case, a fresh server process
per run, and the server order rotated every round. Medians reported; `±` is half the min–max spread
as a percentage of the median. All 80 runs completed with **0 failed calls** and **0 `FAILED`
rows**.

## What is compared

Four gRPC servers serving the exact same `bench.Echo` service
([`crates/akio-grpc/proto/bench_echo.proto`](../../../crates/akio-grpc/proto/bench_echo.proto)) over
h2c loopback, all driven by the same external client (`grpc-bench client`):

- `akio-epoll`: `akio-grpc` (`crates/akio-grpc/examples/grpc-bench.rs`) on `Backend::Epoll` with 4
  event-loop threads, using `akio-protobuf` (`EchoMessage` matching `akio-protobuf-build` output).
- `akio-uring`: same binary on `Backend::IoUring` with 4 event-loop threads.
- `tonic`: `tools/bench-ref/grpc-tonic-ref`, pinned in `Cargo.lock` to `tonic 0.14.10`,
  `tonic-prost 0.14.10`, `prost 0.14.6`, `tokio 1.54.2`, `hyper 1.13.1`, `h2 0.4.21`; 4 Tokio worker
  threads, `tcp_nodelay(true)`.
- `grpc-go`: `tools/bench-ref/grpc-go-ref`, pinned in `go.mod` to `google.golang.org/grpc v1.85.0`
  and `google.golang.org/protobuf v1.36.12` (Go 1.27.4); `GOMAXPROCS=4`.

Two RPC methods at two encoded message sizes (`64 B` and `4096 B` exact protobuf wire length):

- `pb` (`/bench.Echo/Unary`): `EchoMessage { uint64 id; int64 timestamp; string tag; bytes payload; }`.
  Every server decodes the protobuf message (`akio-protobuf`, `prost`, or stock built-in
  `google.golang.org/protobuf` `CodecV2`), increments `id` by 1, and encodes the reply. Before load
  starts, the client verifies full wire-level equality (`reply == expected`) on connection 0; during
  the timed window it verifies `Code::Ok` and exact reply length on every call.
- `raw` (`/bench.Echo/Raw`): raw byte echo without protobuf decode/encode (`RawCodec` in `tonic`,
  pass-through `CodecV2` registered only in `--raw` mode in `grpc-go`), isolating protobuf
  encode/decode overhead on the full gRPC path.

Server CPU per call (`ns/call`) is computed from `/proc/<server_pid>/stat` (`utime + stime`) sampled
across the exact 4 s timed window after warm-up, divided by completed calls.

## Results

### Throughput (unary calls/s, median of 5 rounds)

| Case | akio-epoll | akio-uring | tonic (prost) | grpc-go | akio-epoll / tonic | akio-epoll / grpc-go |
|---|---:|---:|---:|---:|---:|---:|
| `pb 64B` | **786,676** (±0.2%) | **787,134** (±0.4%) | 584,320 (±0.8%) | 346,680 (±1.3%) | **1.35×** | **2.27×** |
| `raw 64B` | **787,241** (±0.3%) | **783,727** (±0.4%) | 592,982 (±1.3%) | 363,467 (±0.5%) | **1.33×** | **2.17×** |
| `pb 4096B` | **385,621** (±0.5%) | **379,942** (±0.3%) | 298,467 (±2.8%) | 256,899 (±9.1%) ¹ | **1.29×** | **1.50×** |
| `raw 4096B` | **384,808** (±0.4%) | **380,220** (±0.5%) | 307,058 (±2.5%) | 268,744 (±1.0%) | **1.25×** | **1.43×** |

¹ `grpc-go` dipped to `213,342` calls/s in round 3 while rounds 1, 2, 4 and 5 were tightly clustered
at `255,301–260,223` calls/s (median `256,899`).

### Server CPU per call (ns/call, lower is better, median of 5 rounds)

| Case | akio-epoll | akio-uring | tonic (prost) | grpc-go | akio-epoll / tonic | akio-epoll / grpc-go |
|---|---:|---:|---:|---:|---:|---:|
| `pb 64B` | **4,108** (±3.3%) | **4,211** (±3.5%) | 6,619 (±0.7%) | 10,109 (±0.2%) | **0.62×** | **0.41×** |
| `raw 64B` | **3,948** (±3.7%) | **4,222** (±3.5%) | 6,501 (±0.9%) | 9,609 (±0.2%) | **0.61×** | **0.41×** |
| `pb 4096B` | **7,086** (±7.3%) | **7,364** (±1.6%) | 13,247 (±2.9%) | 13,856 (±2.2%) | **0.53×** | **0.51×** |
| `raw 4096B` | **7,328** (±3.1%) | **7,067** (±7.2%) | 12,896 (±2.5%) | 13,258 (±0.2%) | **0.57×** | **0.55×** |

### Protobuf decode + encode overhead on the gRPC path (`pb` vs `raw`)

| Server | 64 B rate (`pb / raw`) | 64 B CPU (`pb − raw`) | 4096 B rate (`pb / raw`) | 4096 B CPU (`pb − raw`) |
|---|---:|---:|---:|---:|
| `akio-epoll` | 0.999× (−0.1%) | +160 ns/call (+4.1%) | 1.002× (+0.2%) | −242 ns/call (within noise) |
| `akio-uring` | 1.004× (+0.4%) | −11 ns/call (within noise) | 0.999× (−0.1%) | +297 ns/call (within noise) |
| `tonic` (`prost`) | 0.985× (−1.5%) | +118 ns/call (+1.8%) | 0.972× (−2.8%) | +351 ns/call (+2.7%) |
| `grpc-go` (`protobuf`) | 0.954× (−4.6%) | +500 ns/call (+5.2%) | 0.956× (−4.4%) | +598 ns/call (+4.5%) |

### Per-round values (calls/s / server CPU ns/call)

`pb 64B`:

| Round | akio-epoll | akio-uring | tonic | grpc-go |
|---|---:|---:|---:|---:|
| 1 | 788,696 / 4,108 | 787,325 / 4,264 | 590,569 / 6,570 | 342,735 / 10,146 |
| 2 | 786,630 / 4,236 | 787,134 / 4,211 | 581,176 / 6,646 | 344,735 / 10,109 |
| 3 | 787,726 / 4,078 | 785,336 / 4,075 | 590,972 / 6,557 | 351,520 / 10,099 |
| 4 | 786,676 / 3,963 | 786,595 / 4,043 | 584,142 / 6,621 | 350,986 / 10,107 |
| 5 | 785,367 / 4,170 | 791,373 / 4,337 | 584,320 / 6,619 | 346,680 / 10,117 |

`raw 64B`:

| Round | akio-epoll | akio-uring | tonic | grpc-go |
|---|---:|---:|---:|---:|
| 1 | 787,896 / 3,941 | 779,832 / 4,366 | 588,878 / 6,525 | 366,005 / 9,610 |
| 2 | 788,915 / 3,948 | 781,023 / 4,071 | 594,446 / 6,485 | 366,690 / 9,571 |
| 3 | 785,590 / 4,127 | 786,371 / 4,158 | 603,861 / 6,413 | 362,851 / 9,609 |
| 4 | 787,241 / 3,839 | 783,727 / 4,268 | 592,982 / 6,501 | 363,467 / 9,616 |
| 5 | 784,361 / 4,115 | 784,609 / 4,222 | 591,785 / 6,501 | 363,140 / 9,590 |

`pb 4096B`:

| Round | akio-epoll | akio-uring | tonic | grpc-go |
|---|---:|---:|---:|---:|
| 1 | 384,281 / 7,345 | 379,942 / 7,396 | 298,373 / 13,247 | 257,015 / 13,871 |
| 2 | 385,621 / 7,079 | 381,234 / 7,259 | 299,342 / 13,229 | 260,223 / 13,815 |
| 3 | 383,437 / 6,481 | 380,534 / 7,245 | 282,875 / 13,990 | 213,342 / 14,425 |
| 4 | 387,047 / 7,086 | 379,467 / 7,364 | 298,467 / 13,259 | 256,899 / 13,848 |
| 5 | 385,783 / 7,511 | 378,987 / 7,487 | 299,170 / 13,236 | 255,301 / 13,856 |

`raw 4096B`:

| Round | akio-epoll | akio-uring | tonic | grpc-go |
|---|---:|---:|---:|---:|
| 1 | 383,435 / 7,374 | 378,817 / 7,484 | 307,058 / 12,896 | 270,877 / 13,225 |
| 2 | 384,765 / 7,394 | 380,997 / 7,067 | 306,806 / 12,907 | 268,744 / 13,263 |
| 3 | 385,572 / 7,145 | 381,850 / 6,783 | 294,197 / 13,452 | 267,006 / 13,258 |
| 4 | 384,808 / 7,328 | 380,220 / 6,588 | 307,435 / 12,872 | 265,447 / 13,260 |
| 5 | 386,668 / 6,937 | 378,416 / 7,604 | 309,238 / 12,805 | 270,800 / 13,219 |

## Reading the numbers

- **`akio-grpc` leads both references across every case, and its throughput figures are client-bound
  lower bounds.** Computing `calls/s × server_CPU_ns / 1e9` gives the server CPU-seconds spent per
  wall second (out of 4.00 available):
  - `tonic` saturates its 4 server cores in every case (`3.87` at `pb 64B`, `3.85` at `raw 64B`,
    `3.95` at `pb 4096B`, `3.96` at `raw 4096B`).
  - `grpc-go` uses `3.49–3.56` CPU-seconds/s across all four cases.
  - `akio-epoll` uses only `3.23` (`pb 64B`), `3.11` (`raw 64B`), `2.73` (`pb 4096B`), and `2.82`
    (`raw 4096B`) CPU-seconds/s (`akio-uring`: `3.31`, `3.31`, `2.80`, `2.69`) — the 8-thread
    `grpc-bench client` hits its own ceiling before `akio`'s 4 server cores saturate.
  - Even under that client ceiling, `akio-epoll` delivers **1.35× `tonic`** and **2.27× `grpc-go`**
    on `pb 64B`, and **1.29× `tonic`** and **1.50× `grpc-go`** on `pb 4096B`. Looking at server CPU
    per call (which is unaffected by client saturation), `akio-epoll` spends **0.62× `tonic`** and
    **0.41× `grpc-go`** at `pb 64B` (**0.53×** and **0.51×** at `pb 4096B`).
- **Protobuf decode/encode overhead on the gRPC path is negligible for `akio-protobuf`.** On
  `akio-epoll`, `pb` vs `raw` is within 0.1–0.2% in throughput at both 64 B and 4096 B, and adds
  only `+160 ns/call` (+4.1% of server CPU, close to the ±3.3–3.7% round spread) at 64 B and is
  within round-to-round spread at 4096 B. For comparison, `tonic` (`prost`) pays `+118 ns/call`
  at 64 B and `+351 ns/call` at 4096 B, and `grpc-go` (`google.golang.org/protobuf`) pays
  `+500 ns/call` and `+598 ns/call`. No hot-spot optimization in `akio-grpc` or `akio-protobuf` was
  needed.
- **`epoll` vs `io_uring`:** Within 1.5% on throughput (`786.7k` vs `787.1k` at `pb 64B`; `385.6k`
  vs `379.9k` at `pb 4096B`) and within round-to-round spread on server CPU per call.
- **Not measured here:** gRPC over TLS, gzip compression (`grpc-encoding: gzip`), streaming RPCs
  (server/client/bidi streaming), deadlines (`grpc-timeout`), client-side comparison (`GrpcClient`
  against `tonic` / `grpc-go` clients), and latency percentiles.

## Provenance and raw data

- Measured commit: `6e2078ba4` (branch `team/TM1/M15-T15`). No crate code changed after measurement;
  only this report, README, raw data, and documentation updates were added.
- Raw files in `bench/results/grpc-2026-12-14/raw/`:
  - `rows.tsv`: all 160 rows (`suite<TAB>case<TAB>server<TAB>round<TAB>value`), 0 `FAILED`.
  - `run.log`: full window log including `quiet.sh` service stop/restore lines, per-round load
    averages, ports, PIDs, total calls, server CPU seconds, and `0 failed` on every run.
  - `env.txt`: kernel, CPU count, CPU model, `rustc` and `go` versions, loadavg, and `df -h /`.
  - `summary.md`: `tools/bench/summarize.py` output.
- Host cleanup (rule 19): `bench/results/grpc-2026-12-14/tools/run.sh clean` deleted `/root/t15` on
  `gpu51`, leaving `df -h /` at `68G` free (matching pre-run state) and `gnome-remote-desktop.service`
  and `fit-llm.service` active.
- Summarized in [docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md) and
  [docs/BENCHMARKS.zh-CN.md](../../../docs/BENCHMARKS.zh-CN.md), and recorded in
  [docs/DEV-PLAN.md](../../../docs/DEV-PLAN.md) / [docs/DEV-PLAN.zh-CN.md](../../../docs/DEV-PLAN.zh-CN.md).
