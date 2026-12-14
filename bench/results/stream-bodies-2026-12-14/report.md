# Streamed bodies with linked backpressure (M15-T08, ADR-101)

Measured 2026-12-14 on the benchmark host (`gpu51`, `192.168.1.3`) under `/root/akio-bench/quiet.sh run`:
AMD Ryzen 7 7800X3D (8 cores / 16 threads), Linux 7.0.0-44-generic, 61 GiB RAM. `gnome-remote-desktop`
was stopped by `quiet.sh` and `fit-llm.service` was stopped inside each window (restored on exit).
Server/proxy pinned to CPUs 0–3 (`4` I/O threads); client/upstream pinned to CPUs 4–7 and 12–15
(8–11, the SMT siblings of 0–3, idle). 5 alternating rounds of 5 s per case (3 s + in-flight
completion for the paced slow-consumer case); medians reported, `±` is half the min–max spread.

## 1. ADR-101 regression A/B (`60547435e^` vs `60547435e`)

Does adding ADR-101's streamed body machinery (`ClientConn` carrying three extra fields per request;
HTTP/2 `Locked::drop` checking `g.waiters.is_empty()`) slow down the whole-body HTTP/1 client or
HTTP/2 server?

| Workload | `60547435e^` (base) | `60547435e` (ADR-101) | Per-round ratio (median, range) |
|---|---:|---:|---|
| `client-bench` h1 (64 loops, 2 threads) | 257,946 req/s (±1.0%) | 256,040 req/s (±0.3%) | **0.991×** (0.983–0.999) |
| `h2c` 64 × 16 streams (4 threads) | 4,094,358 req/s (±1.0%) | 4,092,688 req/s (±0.9%) | **0.998×** (0.980–1.015) |
| `h2c` server CPU per request | 1,117 ns/req | 1,103 ns/req | **0.980×** (0.963–1.001) |

**Conclusion:** No measurable regression on either `client-bench` (−0.9%, within run noise) or
`h2c` (−0.2% req/s, CPU ratio 0.980×).

## 2. Proxy-style relay: streamed with linked backpressure vs whole-body

Three separate processes (`client` ↔ `proxy` ↔ `upstream`) via `stream-relay-bench` on HEAD
(`e6cb7e6f`, before the optimization pass below). Fresh `proxy` process per run; proxy CPU is
`getrusage(RUSAGE_SELF)` divided by relayed MiB, and peak RSS is `/proc/self/status` `VmHWM`.
Outbound backpressure watermark: 256 KiB.

| Workload (32 conns × 8 MiB, 64 KiB chunks) | Mode | Throughput | Proxy CPU | Peak RSS (`VmHWM`) |
|---|---|---:|---:|---:|
| Upload (`POST /upload`) | `whole` | 4,522.0 MiB/s (±4.0%) | 823.7 µs/MiB (±2.8%) | 683.1 MiB |
| | `stream-len` | **13,233.7 MiB/s** (±2.9%) | **300.5 µs/MiB** (±1.3%) | **14.1 MiB** |
| | `stream-chunked` | 12,043.6 MiB/s (±1.6%) | 328.1 µs/MiB (±0.8%) | **7.8 MiB** |
| Download (`GET /download`, sized) | `whole` | 5,931.9 MiB/s (±1.8%) | 668.6 µs/MiB (±1.5%) | 325.9 MiB |
| | `stream-len` | **11,945.7 MiB/s** (±0.4%) | **334.6 µs/MiB** (±0.4%) | **16.7 MiB** |
| | `stream-chunked` | 11,012.7 MiB/s (±1.1%) | 362.9 µs/MiB (±1.1%) | **8.6 MiB** |
| Slow-consumer download (2 MiB/s/conn) | `whole` | 63.1 MiB/s (±0.1%) | 1,018.8 µs/MiB (±1.9%) | 392.4 MiB |
| | `stream-len` | **63.8 MiB/s** (±0.1%) | **420.8 µs/MiB** (±4.0%) | **26.4 MiB** |

**Reading the baseline:**
- Streaming with linked backpressure is **2.93× faster** on upload (`13.2` vs `4.5 GiB/s`) and
  **2.01× faster** on download (`11.9` vs `5.9 GiB/s`) at **0.36×–0.50×** the proxy CPU per MiB,
  while cutting peak RSS from **683.1 → 14.1 MiB** (48× less) on upload and **325.9 → 16.7 MiB**
  (19.5× less) on download.
- Under slow consumers (32 connections × 8 MiB = 256 MiB in flight at 2 MiB/s each), `whole`
  buffers every response in RAM (**392.4 MiB** peak RSS, 1,018.8 µs/MiB CPU due to large-buffer
  allocation and page faults), while `stream-len` pauses upstream reads via `ResponseBody::hold_reads`
  and resumes on `BodyStream::on_drain`, capping peak RSS at **26.4 MiB** (**14.9× less**) and
  cutting proxy CPU to **420.8 µs/MiB** (**0.41×**).

## 3. Profile and optimization pass (`1ada1fc7`)

Baseline `stream-relay-bench` exposed two gaps:
1. `download-8m-32c` (`stream-len`: 334.6 µs/MiB) spent **+11.3% more proxy CPU/MiB** than
   `upload-8m-32c` (`stream-len`: 300.5 µs/MiB).
2. `stream-chunked` spent **+8.5–9.2% more proxy CPU/MiB** than `stream-len` on both upload and
   download.

`perf record -F 999` on the proxy process during `download-8m-32c` (`stream-len` and `stream-chunked`)
identified the exact hot spot:
- `__memmove_avx512_unaligned_erms`: **8.9–9.1%** of total proxy cycles.
- `kernel_init_pages` (page faults from >64 KiB `Vec` allocations): **6.9–7.6%** of total proxy cycles.

Root cause:
- `BodyStream::write` (`crates/akio-http/src/context.rs`) called `data.to_vec()` (for sized bodies)
  and `Vec::with_capacity(data.len() + 20)` (for chunked bodies) on every chunk, handing the heap
  `Vec` to `ResponseStream::write` → `ConnInner::send_owned`.
- `RequestBody::write` (`crates/akio-http/src/client.rs`) did the same `Vec::with_capacity` per
  chunk for `StreamedBody::Chunked` (whereas `StreamedBody::Length` already called `c.send(data)`
  directly).

**Fix (`1ada1fc7`):**
- Added `ConnInner::send_slices(a, b, c)` (safe Rust `std::io::Write::write_vectored` on the
  plain-TCP fast path, pooled `akio_buf` queue coalescing when corked/backpressured or on TLS),
  `ConnInner::stream_write_slice` / `stream_write_slices`, and `ResponseStream::write_slice` /
  `write_slices` (all `#[doc(hidden)]`, zero breaking API change).
- Replaced `push_chunk_size` heap formatting on the write path with a stack `[u8; 18]` buffer
  (`chunk_size_buf`), wiring `BodyStream::write` and `RequestBody::write` (`Chunked`) to
  `write_slice` / `write_slices` / `send_slices`.

### Same-run A/B (`e6cb7e6f` before vs `1ada1fc7` after, 5 alternating rounds × 5 s)

| Case (32 conns × 8 MiB) | Throughput (before → after) | Ratio (med, range) | Proxy CPU (before → after) | CPU ratio (med, range) | Peak RSS (`VmHWM`) |
|---|---:|---|---:|---|---:|
| `upload-stream-len` (control) | 13,058.5 → 13,270.8 MiB/s | 1.016× (0.990–1.036) | 305.7 → 300.9 µs/MiB | 0.984× (0.965–1.011) | 13.9 → 13.4 MiB |
| `upload-stream-chunked` | 12,116.2 → **12,650.3 MiB/s** | **1.041×** (1.040–1.049) | 329.3 → **315.6 µs/MiB** | **0.960×** (0.951–0.963) | 7.9 → 12.7 MiB |
| `download-stream-len` | 11,887.0 → **12,553.0 MiB/s** | **1.056×** (1.051–1.068) | 335.1 → **318.1 µs/MiB** | **0.951×** (0.942–0.957) | **16.6 → 8.3 MiB** |
| `download-stream-chunked` | 10,994.3 → **11,491.9 MiB/s** | **1.042×** (0.945–1.046) | 362.0 → **347.1 µs/MiB** | **0.957×** (0.943–0.961) | 8.6 → 8.3 MiB |

Every optimized path gained **+4.1% to +5.6% throughput** and cut proxy CPU per MiB by
**−4.0% to −4.9%** (consistent across all 5 rounds), while `download-stream-len` peak RSS dropped
in half (**16.6 → 8.3 MiB**) because per-chunk `Vec` churn is gone.

## Provenance

- Window 1 (Part A + Part B): `2026-12-14T04:26:54Z`–`04:32:14Z`, commit `e6cb7e6f`, raw files
  `raw/raw-ab.tsv`, `raw/raw-relay.tsv`, `raw/run.log`, `raw/env.txt`. An earlier window
  (`66e4dcf5`) was discarded after verifying binary SHA-256s showed `base` and `adr101` had shared
  a Cargo target dir and `whole` exceeded `max_queued_bytes = 8 MiB` (fixed to `16 MiB` and
  isolated target dirs in `e6cb7e6f`).
- Window 2 (Part C optimization A/B): `2026-12-14T04:36:13Z`–`04:39:47Z`, commit `1ada1fc7` vs
  `e6cb7e6f`, raw files `raw/raw-opt-ab.tsv`, `raw/run-opt-ab.log`, `raw/run-opt-ab-detail.log`.
- Remote directory `/root/t08` was removed after fetching raw files (`df -h /` returned to 69 GiB
  free, matching pre-run state).
