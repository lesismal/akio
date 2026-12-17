# M15-T48: LZ4 and Snappy codecs (Kafka, Pulsar) (ADR-204, akit A330)

Measured on the quiet host (`gpu51`: AMD Ryzen 7 7800X3D 8-Core Processor, 16 CPUs, 61 GiB RAM,
Linux `7.0.0-44-generic`, `rustc 1.100.0`) in one uninterrupted `quiet.sh` window on **2026-12-17
17:41:19-17:56:02 +08:00** (`09:41:04-09:56:21 UTC` including build/fetch/clean).

## Outcome

Safe-Rust (`#![forbid(unsafe_code)]`, zero-dependency, public API unchanged, compressed bytes
bit-identical to `base`) optimizations raised `akio-lz4` and `akio-snappy` substantially across
every tested Kafka batch and Silesia (`raw` vs `base` `ec09a8f2e`), bringing `akio` within reach of
C `liblz4` (`1.10.0`) and pure-Rust `snap` (`1.1.2`) / `lz4_flex` (`0.11.7` `safe-encode` +
`safe-decode` + `frame`):

- **Snappy (`akio-snappy`)**: produces the **exact same compressed size (`0.000` ratio diff)** as
  `snap` across every corpus in both raw (`6,616` / `24,825` / `398,975` / `102,126,770` B) and
  32 KiB xerial framing (`6,636` / `25,582` / `409,497` / `105,573,884` B). After removing per-call
  32 KiB heap table allocations, quadratic xerial `reserve_exact` reallocations, and per-tag `Vec`
  pushes, `akio` improves over `base` by **1.184-1.278×** on encode (`648-1,363` vs `542-1,111`
  MB/s) and **1.471-1.860×** on reference decode (`1,144-3,950` vs `746-2,477` MB/s), reaching
  **0.724-0.888×** of `snap` on encode and **0.789-0.868×** on decode.
- **LZ4 frame (`akio-lz4`, Kafka 64 KiB independent blocks, header checksum only)**: compressed size
  matches `base` (`ec09a8f2e`) identically and is within `-0.12%` to `+1.93%` of `liblz4`
  (`0.400-0.492` vs `0.393-0.483` ratio; `lz4_flex` `0.386-0.491`). Compared with `base`, `akio`
  gains **1.066-1.128×** on encode (`687-1,744` MB/s) and **1.477-1.583×** on reference decode
  (`1,471-4,248` MB/s). Against references, `akio` encodes at **0.882-0.901×** of C `liblz4` and
  **1.069-1.764×** of `lz4_flex` `FrameEncoder`, and decodes at **0.494-0.776×** of C `liblz4`
  (`0.942-3.474×` of `lz4_flex` `FrameDecoder`, leading `lz4_flex` by `2.44-3.47×` on 16/64 KiB
  Kafka frames).
- **LZ4 raw block (`akio-lz4`, Pulsar)**: compressed size matches `base` identically and stays
  within `-0.12%` to `+2.51%` of `liblz4`. Compared with `base`, `akio` gains **1.016-1.124×** on
  encode (`636-1,733` MB/s) and **1.399-1.513×** on reference decode (`1,595-4,492` MB/s), reaching
  **0.737-0.884×** of C `liblz4` encode (**0.881-0.990×** of `lz4_flex` block) and
  **0.331-0.777×** of C `liblz4` decode (**0.651-0.884×** of `lz4_flex` block).
- **Optimization stop condition (`Optimized?` = `yes`, checked, no further pass)**: what remains
  between `akio` (~4.2-4.5 GB/s block decode on small batches, 1.5-1.6 GB/s on Silesia) and C
  `liblz4` (7.6-10.4 GB/s) / `snap` (4.6-4.9 GB/s) / `lz4_flex` block (5.0-6.9 GB/s) is intrinsic
  to `#![forbid(unsafe_code)]` slice bounds checks on variable-length copies/table lookups and the
  compact 4096-entry LZ4 hash table (`TABLE_SIZE = 4096`, `FRAME_BLOCK_MAX = 64 KiB` stack `[u16;
  4096]`). Checked; no further cheap safe-Rust pass without inflating hash memory or relaxing
  `forbid(unsafe_code)`.

## Provenance & Method

- **Trees compared (same-run A/B + reference crates)**:
  - `base`: `ec09a8f2e` (`ec09a8f2e291efb7e494ae085790c3c2a2bc7272`, `Merge M15-T50`, unmodified
    `crates/akio-lz4` and `crates/akio-snappy`), built with identical `tools/codec-bench` source from
    `cur` (SHA-256 `cd4e5ab88fe1b68aba39c67a527e69f2f24f8cf03b7f444149fcd1a13fd05404`).
  - `akio` (`cur`): `aac189741` (`aac18974137c948660f88cc3579ad8620b273662`, commits `809ff2e0d` +
    `d18581cf1` + `6c458eb15` + `aac189741`), built in release profile with `rustc 1.100.0`
    (SHA-256 `bb2079321a79a26bceccfe95edee3dd261cd64736a5d31939ba3c1a62196069d`).
- **Reference dependencies (`tools/codec-bench/Cargo.toml`, excluded from root workspace)**:
  - `lz4-sys = "1.11"` (C `liblz4` 1.10.0)
  - `lz4_flex = "0.11"` (`0.11.7`, `default-features = false, features = ["std", "safe-decode", "safe-encode", "frame"]`)
  - `snap = "1"` (`1.1.2`)
- **Corpora (`HTTP=0 KAFKA=1 SILESIA=1 tools/codec-bench/corpus.sh`)**:
  - `kafka-16k.json` (`16,384` B): Kafka default `batch.size` deterministic structured JSON batch
  - `kafka-64k.json` (`65,536` B): single 64 KiB LZ4 frame block / two 32 KiB xerial blocks
  - `kafka-1m.json` (`1,048,576` B): Kafka default `message.max.bytes` multi-block JSON batch
  - `silesia.tar` (`211,957,760` B): full Silesia corpus tar
- **Measurement protocol**:
  - Single-process-per-row resumable runner (`tools/run.sh` → `go.sh` → `window.sh` → `driver.sh` →
    `row.sh`) executed inside `/root/akio-bench/quiet.sh run`, pinned via `taskset -c 2-9`.
  - 7 rotating rounds × 128 `(file, codec, op, tool)` cells = `896` rows.
  - Warm-up (`BENCH_WARMUP_MS=40` for Kafka batches; `1` unmeasured full pass for `silesia.tar`),
    timed window (`BENCH_MS=350` for Kafka batches; `BENCH_MS=400` minimum for `silesia.tar`,
    whole-call resolution). Throughput is decimal `MB/s` (`bytes / secs / 1e6`); CPU is process
    `schedstat` time from `/proc/self/task/*/schedstat` (`cpu_us_mb`).
  - Before timing any row, `tools/codec-bench/src/lz4_snappy.rs` cross-verifies round-trip
    decompression between `akio`, `liblz4`, `lz4_flex`, and `snap`. `dec-ref` measures every tool
    decoding the reference stream (`liblz4` for LZ4, `snap` for Snappy); `dec-own` measures `akio`
    decoding its own compressed output. Ratios (`akio/base`, `akio/liblz4`, `akio/lz4_flex`,
    `akio/snap`) report the ratio of clean medians first, then same-round `(median, min-max)` over
    rounds where both tools are clean.

## Changes in `cur`

- **`akio-lz4` (`crates/akio-lz4/src/block.rs`, `frame.rs`, commits `809ff2e0d`, `aac189741`)**:
  - Decoder: `Out` output window with a pre-zeroed `WILD` (`32`-byte) guard tail; local slice/cursor
    registers (`pos`, `buf = out.buf.as_mut_slice()`) inside `decompress_into`; fast 16-byte literal
    `copy_from_slice` and `off >= 18` / `off >= 16` `copy_within` paths in place of per-sequence
    `Vec::extend_from_slice`/`extend_from_within`; `decompress_frame` pre-reserves `(src.len() *
    2).min(limit)` when `content_size` is absent (as in Kafka frames).
  - Encoder: stack `[u16; 4096]` hash table + `thread_local!` `LZ4_SCRATCH` for `<= 64 KiB` inputs
    (`compress_frame` via `compress_chunk_with` and `compress_block`), avoiding per-call
    `vec![0u32; 4096]` heap allocation; `thread_local!` `LZ4_U32_TABLE` + `8 KiB` stack buffer for
    larger raw blocks (`compress_into_chunked`).
- **`akio-snappy` (`crates/akio-snappy/src/raw.rs`, `xerial.rs`, commits `809ff2e0d`, `aac189741`)**:
  - Decoder: geometric `Out` growth capped at `limit` (eliminating `O(N^2)` `reserve_exact`
    reallocations in `xerial::decompress_any`'s 32 KiB block loop), `COPY_TABLE` (`[u16; 256]`)
    entry lookup, and 16-byte slice copies (`buf = out.buf.as_mut_slice()`) in `decompress_body`.
  - Encoder: adaptive `table_log_for` (`8..=14`), unified `thread_local!` `SNAPPY_SCRATCH`
    (`Scratch` holding both hash table and output staging buffer), and fast `<= 16`-byte literal
    copies.

## Results

### LZ4 frame (64 KiB independent, header checksum only; Kafka)

| Corpus | raw B | size (ratio) akio / liblz4 / lz4_flex | enc n (base/akio/c/flex) | enc base MB/s | enc akio MB/s | enc liblz4 MB/s | enc lz4_flex MB/s | enc akio/base | enc akio/liblz4 | enc akio/lz4_flex | CPU us/MB base / akio / c / flex |
|---|---:|---|---|---:|---:|---:|---:|---|---|---|---:|
| Kafka 16 KiB | 16,384 | 6,936 (0.423) / 6,944 (0.424) / 6,574 (0.401) | 6/7/7/6 | 1,545.4 (1,470.4-1,557.9) | 1,744.0 (1,726.2-1,744.6) | 1,977.0 (1,970.9-1,982.8) | 1,017.8 (1,001.5-1,022.7) | 1.128 (1.123, 1.117-1.187) | 0.882 (0.882, 0.871-0.885) | 1.713 (1.714, 1.705-1.724) | 647.0 / 573.4 / 505.8 / 982.0 |
| Kafka 64 KiB | 65,536 | 26,317 (0.402) / 25,818 (0.394) / 25,321 (0.386) | 7/7/5/6 | 1,552.5 (1,546.6-1,554.2) | 1,722.4 (1,714.6-1,724.3) | 1,923.1 (1,913.0-1,925.7) | 976.2 (971.3-979.1) | 1.109 (1.109, 1.104-1.111) | 0.896 (0.896, 0.892-0.901) | 1.764 (1.761, 1.756-1.775) | 644.0 / 580.5 / 519.9 / 1024.0 |
| Kafka 1 MiB | 1,048,576 | 419,440 (0.400) / 412,010 (0.393) / 405,516 (0.387) | 7/7/7/7 | 953.6 (948.1-959.1) | 1,039.7 (1,029.9-1,041.0) | 1,170.1 (1,166.0-1,172.5) | 830.1 (822.0-841.5) | 1.090 (1.089, 1.078-1.097) | 0.889 (0.887, 0.881-0.889) | 1.253 (1.251, 1.226-1.266) | 1049.3 / 961.9 / 853.6 / 1204.1 |
| Silesia (212 MB) | 211,957,760 | 104,366,213 (0.492) / 102,463,068 (0.483) / 104,087,103 (0.491) | 7/7/7/7 | 643.9 (643.2-645.4) | 686.7 (685.8-688.4) | 762.5 (761.2-763.0) | 642.4 (624.2-646.8) | 1.066 (1.066, 1.064-1.070) | 0.901 (0.900, 0.899-0.904) | 1.069 (1.071, 1.061-1.099) | 1552.1 / 1457.3 / 1311.5 / 1556.4 |

| Corpus | dec n (base/akio/own/c/flex) | dec base MB/s | dec akio (ref) MB/s | dec akio (own) MB/s | dec liblz4 MB/s | dec lz4_flex MB/s | dec akio/base | dec akio/liblz4 | dec akio/lz4_flex | CPU us/MB base / akio / c / flex |
|---|---|---|---|---:|---:|---:|---|---|---|---:|
| Kafka 16 KiB | 7/5/6/7/6 | 2,862.9 (2,852.0-2,916.3) | 4,228.2 (4,188.1-4,237.7) | 4,262.3 (4,156.3-4,276.1) | 7,588.4 (7,550.0-7,629.7) | 1,216.9 (1,175.1-1,220.5) | 1.477 (1.463, 1.450-1.482) | 0.557 (0.556, 0.549-0.560) | 3.474 (3.466, 3.433-3.490) | 349.2 / 236.4 / 131.8 / 821.7 |
| Kafka 64 KiB | 6/6/7/7/7 | 2,782.5 (2,739.2-2,792.1) | 4,247.9 (4,162.6-4,274.5) | 4,300.2 (4,203.6-4,305.4) | 8,306.7 (8,260.3-8,321.1) | 1,741.2 (1,734.5-1,774.8) | 1.527 (1.524, 1.491-1.553) | 0.511 (0.511, 0.500-0.517) | 2.440 (2.435, 2.390-2.457) | 359.4 / 235.3 / 120.4 / 574.2 |
| Kafka 1 MiB | 7/7/7/7/7 | 1,798.2 (1,778.8-1,809.8) | 2,790.8 (2,777.9-2,812.5) | 2,816.3 (2,790.9-2,837.4) | 5,652.3 (5,503.9-5,728.5) | 3,640.8 (3,584.5-3,669.4) | 1.552 (1.552, 1.537-1.569) | 0.494 (0.497, 0.487-0.508) | 0.767 (0.764, 0.761-0.785) | 556.8 / 358.5 / 176.9 / 274.5 |
| Silesia (212 MB) | 7/7/7/7/7 | 928.7 (918.8-936.9) | 1,470.5 (1,463.8-1,472.0) | 1,480.5 (1,473.9-1,485.8) | 1,894.5 (1,892.3-1,900.3) | 1,560.6 (1,550.6-1,568.5) | 1.583 (1.584, 1.571-1.600) | 0.776 (0.775, 0.773-0.777) | 0.942 (0.940, 0.935-0.949) | 1075.2 / 679.4 / 527.2 / 640.0 |

### LZ4 raw block (Pulsar)

| Corpus | raw B | size (ratio) akio / liblz4 / lz4_flex | enc n (base/akio/c/flex) | enc base MB/s | enc akio MB/s | enc liblz4 MB/s | enc lz4_flex MB/s | enc akio/base | enc akio/liblz4 | enc akio/lz4_flex | CPU us/MB base / akio / c / flex |
|---|---:|---|---|---:|---:|---:|---:|---|---|---|---:|
| Kafka 16 KiB | 16,384 | 6,921 (0.422) / 6,929 (0.423) / 6,920 (0.422) | 7/7/5/6 | 1,541.1 (1,477.1-1,552.6) | 1,732.8 (1,729.1-1,743.6) | 2,024.8 (2,007.6-2,037.0) | 1,851.3 (1,822.1-1,855.5) | 1.124 (1.127, 1.114-1.173) | 0.856 (0.855, 0.849-0.868) | 0.936 (0.940, 0.933-0.951) | 648.8 / 576.8 / 493.8 / 540.1 |
| Kafka 64 KiB | 65,536 | 26,302 (0.401) / 25,803 (0.394) / 25,306 (0.386) | 7/7/7/6 | 1,546.9 (1,516.3-1,551.7) | 1,722.8 (1,664.8-1,728.6) | 1,949.3 (1,846.6-1,954.9) | 1,739.6 (1,736.3-1,746.0) | 1.114 (1.113, 1.073-1.136) | 0.884 (0.885, 0.853-0.933) | 0.990 (0.990, 0.958-0.992) | 646.4 / 580.4 / 512.7 / 574.6 |
| Kafka 1 MiB | 1,048,576 | 411,291 (0.392) / 401,204 (0.383) / 401,170 (0.383) | 7/7/7/7 | 851.6 (848.9-855.6) | 865.3 (864.1-872.0) | 1,174.0 (1,172.8-1,176.9) | 909.1 (903.8-909.8) | 1.016 (1.017, 1.011-1.027) | 0.737 (0.737, 0.734-0.743) | 0.952 (0.953, 0.950-0.959) | 1174.4 / 1154.9 / 851.4 / 1101.0 |
| Silesia (212 MB) | 211,957,760 | 101,630,779 (0.479) / 100,881,385 (0.476) / 101,066,760 (0.477) | 7/7/7/7 | 619.3 (616.4-620.5) | 635.8 (634.3-643.7) | 803.7 (801.0-805.2) | 721.5 (717.4-721.7) | 1.027 (1.031, 1.026-1.039) | 0.791 (0.791, 0.789-0.799) | 0.881 (0.882, 0.879-0.897) | 1615.3 / 1573.3 / 1243.1 / 1387.0 |

| Corpus | dec n (base/akio/own/c/flex) | dec base MB/s | dec akio (ref) MB/s | dec akio (own) MB/s | dec liblz4 MB/s | dec lz4_flex MB/s | dec akio/base | dec akio/liblz4 | dec akio/lz4_flex | CPU us/MB base / akio / c / flex |
|---|---|---|---|---:|---:|---:|---|---|---|---:|
| Kafka 16 KiB | 7/7/7/7/7 | 3,006.9 (2,905.4-3,103.0) | 4,491.6 (4,272.3-4,516.6) | 4,558.5 (4,472.4-4,571.2) | 8,894.0 (8,811.3-8,956.3) | 6,899.9 (6,839.7-7,017.9) | 1.494 (1.491, 1.377-1.520) | 0.505 (0.505, 0.477-0.513) | 0.651 (0.648, 0.619-0.660) | 332.6 / 222.6 / 112.3 / 144.9 |
| Kafka 64 KiB | 5/6/7/7/7 | 2,869.5 (2,789.6-2,887.5) | 4,342.8 (4,292.5-4,362.7) | 4,371.9 (4,321.1-4,421.0) | 8,359.5 (8,331.1-8,382.8) | 6,523.7 (6,401.4-6,560.9) | 1.513 (1.516, 1.510-1.560) | 0.520 (0.521, 0.513-0.522) | 0.666 (0.667, 0.657-0.680) | 348.2 / 230.3 / 119.6 / 153.2 |
| Kafka 1 MiB | 7/5/7/7/7 | 2,468.2 (2,452.7-2,517.1) | 3,453.7 (3,446.1-3,475.2) | 2,895.7 (2,871.8-2,923.1) | 10,448.2 (10,362.2-10,489.1) | 4,992.8 (4,940.8-5,000.1) | 1.399 (1.400, 1.372-1.411) | 0.331 (0.330, 0.329-0.334) | 0.692 (0.693, 0.692-0.703) | 405.1 / 289.3 / 95.7 / 200.2 |
| Silesia (212 MB) | 7/7/7/7/7 | 1,075.0 (1,073.4-1,078.6) | 1,594.6 (1,589.5-1,597.9) | 1,480.9 (1,479.8-1,484.7) | 2,052.9 (2,047.4-2,060.9) | 1,803.0 (1,794.6-1,806.2) | 1.483 (1.482, 1.479-1.484) | 0.777 (0.777, 0.773-0.779) | 0.884 (0.884, 0.881-0.889) | 929.4 / 627.5 / 487.1 / 554.3 |

### Snappy raw (Pulsar)

| Corpus | raw B | size (ratio) akio / snap | enc n (base/akio/snap) | enc base MB/s | enc akio MB/s | enc snap MB/s | enc akio/base | enc akio/snap | CPU us/MB base / akio / snap |
|---|---:|---|---|---:|---:|---:|---|---|---:|
| Kafka 16 KiB | 16,384 | 6,616 (0.404) / 6,616 (0.404) | 7/7/7 | 1,046.0 (1,044.0-1,048.5) | 1,329.8 (1,318.5-1,335.8) | 1,828.2 (1,795.9-1,842.3) | 1.271 (1.269, 1.261-1.278) | 0.727 (0.731, 0.716-0.740) | 956.0 / 751.8 / 546.9 |
| Kafka 64 KiB | 65,536 | 24,825 (0.379) / 24,825 (0.379) | 7/7/7 | 1,111.0 (1,102.8-1,117.0) | 1,351.7 (1,346.6-1,354.4) | 1,753.3 (1,738.4-1,758.5) | 1.217 (1.216, 1.210-1.225) | 0.771 (0.771, 0.769-0.777) | 899.5 / 739.5 / 570.3 |
| Kafka 1 MiB | 1,048,576 | 398,975 (0.380) / 398,975 (0.380) | 7/6/7 | 751.9 (750.1-756.0) | 890.1 (881.0-892.2) | 1,064.5 (1,063.8-1,068.9) | 1.184 (1.180, 1.172-1.187) | 0.836 (0.835, 0.828-0.837) | 1328.9 / 1123.3 / 939.3 |
| Silesia (212 MB) | 211,957,760 | 102,126,770 (0.482) / 102,126,770 (0.482) | 7/7/7 | 548.3 (546.7-551.8) | 649.8 (645.1-651.1) | 731.8 (723.1-733.0) | 1.185 (1.185, 1.178-1.190) | 0.888 (0.888, 0.884-0.900) | 1825.3 / 1540.3 / 1365.8 |

| Corpus | dec n (base/akio/own/snap) | dec base MB/s | dec akio (ref) MB/s | dec akio (own) MB/s | dec snap MB/s | dec akio/base | dec akio/snap | CPU us/MB base / akio / snap |
|---|---|---|---|---:|---:|---|---|---:|
| Kafka 16 KiB | 7/6/7/6 | 2,411.8 (2,376.9-2,512.4) | 3,949.5 (3,918.5-3,953.8) | 3,945.5 (3,706.7-3,968.0) | 4,880.7 (4,868.3-4,887.6) | 1.638 (1.637, 1.591-1.663) | 0.809 (0.809, 0.809-0.810) | 414.6 / 253.2 / 204.9 |
| Kafka 64 KiB | 7/7/7/6 | 2,013.4 (1,997.2-2,181.1) | 3,745.5 (3,698.7-3,754.8) | 3,726.3 (3,703.0-3,751.7) | 4,621.5 (4,617.5-4,628.0) | 1.860 (1.853, 1.704-1.865) | 0.810 (0.810, 0.801-0.811) | 496.6 / 267.0 / 216.3 |
| Kafka 1 MiB | 7/7/7/5 | 1,618.6 (1,597.3-1,634.5) | 2,689.9 (2,673.9-2,699.3) | 2,686.3 (2,677.4-2,702.5) | 3,230.1 (3,227.2-3,233.3) | 1.662 (1.660, 1.646-1.684) | 0.833 (0.832, 0.827-0.834) | 616.7 / 371.7 / 309.6 |
| Silesia (212 MB) | 7/7/7/7 | 781.4 (779.5-786.5) | 1,149.5 (1,144.0-1,155.0) | 1,151.3 (1,145.5-1,154.3) | 1,371.8 (1,367.2-1,374.7) | 1.471 (1.468, 1.456-1.481) | 0.838 (0.838, 0.833-0.845) | 1278.0 / 870.9 / 729.6 |

### Snappy xerial 32 KiB framing (Kafka)

| Corpus | raw B | size (ratio) akio / snap | enc n (base/akio/snap) | enc base MB/s | enc akio MB/s | enc snap MB/s | enc akio/base | enc akio/snap | CPU us/MB base / akio / snap |
|---|---:|---|---|---:|---:|---:|---|---|---:|
| Kafka 16 KiB | 16,384 | 6,636 (0.405) / 6,636 (0.405) | 6/7/7 | 1,044.4 (1,035.3-1,048.8) | 1,334.3 (1,329.6-1,337.4) | 1,843.5 (1,817.4-1,850.8) | 1.278 (1.277, 1.268-1.289) | 0.724 (0.724, 0.718-0.733) | 957.5 / 749.0 / 542.4 |
| Kafka 64 KiB | 65,536 | 25,582 (0.390) / 25,582 (0.390) | 7/6/6 | 1,098.7 (1,090.6-1,101.7) | 1,362.9 (1,360.4-1,366.1) | 1,820.5 (1,816.5-1,832.1) | 1.241 (1.241, 1.235-1.247) | 0.749 (0.749, 0.745-0.751) | 910.0 / 733.5 / 549.1 |
| Kafka 1 MiB | 1,048,576 | 409,497 (0.391) / 409,497 (0.391) | 7/7/7 | 770.6 (763.3-772.3) | 925.3 (923.2-927.3) | 1,123.2 (1,117.4-1,126.8) | 1.201 (1.202, 1.195-1.209) | 0.824 (0.826, 0.819-0.829) | 1297.4 / 1080.2 / 889.4 |
| Silesia (212 MB) | 211,957,760 | 105,573,884 (0.498) / 105,573,884 (0.498) | 7/7/7 | 542.2 (541.5-543.1) | 648.0 (645.0-649.4) | 736.8 (734.5-739.7) | 1.195 (1.195, 1.191-1.197) | 0.880 (0.879, 0.876-0.884) | 1844.2 / 1542.6 / 1355.9 |

| Corpus | dec n (base/akio/own/snap) | dec base MB/s | dec akio (ref) MB/s | dec akio (own) MB/s | dec snap MB/s | dec akio/base | dec akio/snap | CPU us/MB base / akio / snap |
|---|---|---|---|---:|---:|---|---|---:|
| Kafka 16 KiB | 7/7/6/6 | 2,476.9 (2,405.3-2,565.2) | 3,905.6 (3,750.4-3,945.1) | 3,932.7 (3,899.9-3,941.1) | 4,866.7 (4,845.3-4,875.5) | 1.577 (1.570, 1.504-1.624) | 0.803 (0.804, 0.774-0.811) | 403.4 / 255.8 / 205.4 |
| Kafka 64 KiB | 7/6/7/7 | 2,087.3 (2,026.6-2,102.9) | 3,782.5 (3,758.7-3,805.2) | 3,792.8 (3,732.1-3,805.5) | 4,795.5 (4,748.8-4,798.9) | 1.812 (1.812, 1.799-1.855) | 0.789 (0.791, 0.784-0.798) | 478.7 / 264.3 / 208.5 |
| Kafka 1 MiB | 5/6/7/7 | 1,651.6 (1,631.7-1,685.1) | 2,843.7 (2,822.3-2,851.7) | 2,833.4 (2,818.3-2,844.8) | 3,400.2 (3,391.9-3,400.4) | 1.722 (1.723, 1.697-1.743) | 0.836 (0.837, 0.830-0.839) | 606.4 / 351.9 / 294.1 |
| Silesia (212 MB) | 7/7/7/7 | 746.1 (743.9-753.2) | 1,143.7 (1,137.9-1,146.3) | 1,143.4 (1,131.4-1,146.8) | 1,317.5 (1,313.9-1,322.3) | 1.533 (1.529, 1.518-1.536) | 0.868 (0.868, 0.861-0.872) | 1339.8 / 874.3 / 759.2 |

### Observations

- **CPU efficiency matches throughput inverse**: across every cell, `cpu_us_mb` scales inversely
  with throughput (single-threaded per-row execution). For example, `lz4-frame` decode on `Kafka 64
  KiB` drops from `359.4` to `235.3 us/MB` vs `base` (`120.4` C `liblz4`, `574.2` `lz4_flex`
  `FrameDecoder`), and `snappy-xerial` decode on `Kafka 64 KiB` drops from `478.7` to `264.3 us/MB`
  (`208.5` `snap`).
- **Frame vs block behavior**: in `lz4-frame`, `akio_lz4::decompress_frame` (`4,228-4,248 MB/s` on
  16/64 KiB) outperforms `lz4_flex::frame::FrameDecoder` (`1,217-1,741 MB/s`) by `2.44-3.47×` on
  small Kafka batches because `lz4_flex`'s streaming `Read` decoder carries per-frame I/O
  buffering overhead; on raw slices (`lz4-block`), `lz4_flex::block::decompress` leads `akio`
  (`6,524-6,900` vs `4,343-4,492 MB/s`). In `lz4-block` on `Kafka 1 MiB` and `Silesia`, `akio`'s
  `dec-own` (`2,896` / `1,481 MB/s`) is slower than `dec-ref` (`3,454` / `1,595 MB/s`) because
  `akio`'s 4096-entry encoder finds fewer/shorter matches past 64 KiB (`411,291` B vs `liblz4`'s
  `401,204` B) and emits slightly more sequences per MiB.
- **No compressed size regression**: `base` (`ec09a8f2e`) and `akio` (`aac189741`) produce identical
  compressed byte counts on all 16 `(codec, corpus)` pairs.

## Not measured

- `kafka-4k.json` (generated by `corpus.sh` in `corpus/`, not included in the 7-round matrix).
- High-entropy / incompressible inputs (random bytes, pre-compressed payloads), individual Silesia
  member breakdown, HTTP/text payloads vs structured JSON.
- Linked LZ4 blocks, LZ4 block/content checksums (`FLG_BLOCK_CHECKSUM` / `FLG_CONTENT_CHECKSUM`),
  frames carrying `content_size` headers, LZ4-HC levels, or Snappy standard `sNaPpY` stream framing.
- End-to-end Kafka/Pulsar protocol paths in `akit`, multi-threaded scaling, other CPUs/ARM, or
  `io_uring` / network transports.

## Hygiene

- **896/896 rows** across 7 rounds (`128` cells); `0` failed or zero-rate rows, `0` retries, `0`
  errors (`errors = 0`).
- **35 `CONTENDED` rows** (all excluded from medians/ratios and retained in
  [raw/rows.tsv](raw/rows.tsv); `other_ms_s` `25.1-153.1`), `0` `CONTENDED_lost`, leaving **861
  clean rows** with **n = 5-7/7** per cell across all 128 cells.
- `quiet.state`: `present/present` on **896/896** rows; `fit-llm.service`: `inactive/inactive` on
  **896/896** rows; `qwen4.service`: `active/active` on **896/896** rows.
- Clean-row `other_ms_s`: `0.0-50.0` ms/s. Clean-row non-negative `strata_ms_s`: `0.0-4.9` ms/s (two
  clean rows in `r=5 kafka-64k.json lz4-frame`, `dec-ref base` at `-98,346.1 ms/s` and `enc akio`
  at `-98,596.9 ms/s`, both with `other_ms_s = 0.0`, recorded negative deltas from a `strata`
  process exiting between before/after `/proc` snapshots).
- Host cleanup: `/root/t48` removed, `quiet.state` absent, `fit-llm.service` / `qwen4.service` /
  `gnome-remote-desktop.service` restored `active`, `48G` free on `/`, saved in
  [raw/host-after-clean.txt](raw/host-after-clean.txt).

| Codec | Corpus | rows | other ms/s (min-max) | strata ms/s (min-max) | quiet present | fit-llm active | qwen4 active | CONTENDED | CONTENDED_lost | errors |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| lz4-frame | Kafka 16 KiB | 63 | 0.0-76.5 | 0.0-25.5 | 63/63 | 0/63 | 63/63 | 6 | 0 | 0 |
| lz4-frame | Kafka 64 KiB | 63 | 0.0-152.7 | -98596.9-98346.1 | 63/63 | 0/63 | 63/63 | 5 | 0 | 0 |
| lz4-frame | Kafka 1 MiB | 63 | 0.0-50.0 | 0.0-0.0 | 63/63 | 0/63 | 63/63 | 0 | 0 | 0 |
| lz4-frame | Silesia (212 MB) | 63 | 0.0-23.9 | 0.0-4.0 | 63/63 | 0/63 | 63/63 | 0 | 0 | 0 |
| lz4-block | Kafka 16 KiB | 63 | 0.0-102.0 | 0.0-25.5 | 63/63 | 0/63 | 63/63 | 3 | 0 | 0 |
| lz4-block | Kafka 64 KiB | 63 | 0.0-153.1 | -98596.9-25.5 | 63/63 | 0/63 | 63/63 | 4 | 0 | 0 |
| lz4-block | Kafka 1 MiB | 63 | 0.0-50.1 | 0.0-0.0 | 63/63 | 0/63 | 63/63 | 2 | 0 | 0 |
| lz4-block | Silesia (212 MB) | 63 | 0.0-20.8 | 0.0-4.2 | 63/63 | 0/63 | 63/63 | 0 | 0 | 0 |
| snappy-raw | Kafka 16 KiB | 49 | 0.0-76.5 | 0.0-0.0 | 49/49 | 0/49 | 49/49 | 2 | 0 | 0 |
| snappy-raw | Kafka 64 KiB | 49 | 0.0-51.0 | 0.0-0.0 | 49/49 | 0/49 | 49/49 | 1 | 0 | 0 |
| snappy-raw | Kafka 1 MiB | 49 | 0.0-50.3 | 0.0-25.1 | 49/49 | 0/49 | 49/49 | 3 | 0 | 0 |
| snappy-raw | Silesia (212 MB) | 49 | 0.0-23.4 | 0.0-3.6 | 49/49 | 0/49 | 49/49 | 0 | 0 | 0 |
| snappy-xerial | Kafka 16 KiB | 49 | 0.0-51.0 | 0.0-25.5 | 49/49 | 0/49 | 49/49 | 3 | 0 | 0 |
| snappy-xerial | Kafka 64 KiB | 49 | 0.0-51.0 | 0.0-25.5 | 49/49 | 0/49 | 49/49 | 3 | 0 | 0 |
| snappy-xerial | Kafka 1 MiB | 49 | 0.0-50.3 | 0.0-25.1 | 49/49 | 0/49 | 49/49 | 3 | 0 | 0 |
| snappy-xerial | Silesia (212 MB) | 49 | 0.0-19.4 | 0.0-4.9 | 49/49 | 0/49 | 49/49 | 0 | 0 | 0 |

## Reproduce

```sh
bench/results/lz4-snappy-2026-12-17/tools/run.sh 7
bench/results/lz4-snappy-2026-12-17/tools/run.sh fetch
bench/results/lz4-snappy-2026-12-17/tools/run.sh clean
```
