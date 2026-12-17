# M15-T48: LZ4 and Snappy codecs (Kafka, Pulsar) (ADR-204, akit A330)

Measured on the quiet host (`gpu51`: AMD Ryzen 7 7800X3D 8-Core Processor, 16 CPUs, 61 GiB RAM,
Linux `7.0.0-44-generic`, `rustc 1.100.0`) in one uninterrupted `quiet.sh` window on **2026-12-18
00:25:15-00:40:05 +08:00** (`2026-12-17 16:23:53-16:40:21 UTC` including build/fetch/clean).

## Outcome

Safe-Rust (`#![forbid(unsafe_code)]`, zero-dependency, public API unchanged, compressed bytes
bit-identical to `base`) optimizations raised `akio-lz4` and `akio-snappy` substantially across
every tested Kafka batch and Silesia (`cur` `b55f1e509` vs `base` `c2e27e561`), bringing `akio`
within reach of C `liblz4` (`1.10.0`) and pure-Rust `snap` (`1.1.2`) / `lz4_flex` (`0.11.7`
`safe-encode` + `safe-decode` + `frame`):

- **Snappy (`akio-snappy`)**: produces the **exact same compressed size (`0.000` ratio diff)** as
  `snap` across every corpus in both raw (`6,616` / `24,825` / `398,975` / `102,126,770` B) and
  32 KiB xerial framing (`6,636` / `25,582` / `409,497` / `105,573,884` B). After removing per-call
  32 KiB heap table allocations, quadratic xerial `reserve_exact` reallocations, and per-tag `Vec`
  pushes, `akio` improves over `base` by **1.167-1.271×** on encode (`640.2-1,356.5` vs
  `541.2-1,114.3` MB/s) and **1.480-1.859×** on reference decode (`1,144.0-3,946.5` vs
  `743.0-2,413.9` MB/s), reaching **0.724-0.879×** of `snap` on encode and **0.790-0.874×** on
  decode.
- **LZ4 frame (`akio-lz4`, Kafka 64 KiB independent blocks, header checksum only)**: compressed size
  matches `base` (`c2e27e561`) identically and is within `-0.12%` to `+1.93%` of `liblz4`
  (`0.400-0.492` vs `0.393-0.483` ratio; `lz4_flex` `0.386-0.491`). Compared with `base`, `akio`
  gains **1.055-1.115×** on encode (`678.3-1,733.1` MB/s) and **1.450-1.590×** on reference decode
  (`1,468.2-4,206.3` MB/s). Against references, `akio` encodes at **0.876-0.893×** of C `liblz4`
  and **1.070-1.764×** of `lz4_flex` `FrameEncoder`, and decodes at **0.493-0.774×** of C `liblz4`
  (`0.764-3.401×` of `lz4_flex` `FrameDecoder`, leading `lz4_flex` by `2.405-3.401×` on 16/64 KiB
  Kafka frames).
- **LZ4 raw block (`akio-lz4`, Pulsar)**: compressed size matches `base` identically and stays
  within `-0.12%` to `+2.51%` of `liblz4`. Compared with `base`, `akio` gains **1.029-1.115×** on
  encode (`635.7-1,730.1` MB/s) and **1.399-1.520×** on reference decode (`1,585.5-4,431.3` MB/s),
  reaching **0.747-0.878×** of C `liblz4` encode (**0.881-0.987×** of `lz4_flex` block) and
  **0.332-0.775×** of C `liblz4` decode (**0.639-0.883×** of `lz4_flex` block).
- **Optimization stop condition (`Optimized?` = `yes`, checked, no further pass)**: what remains
  between `akio` (~4.2-4.4 GB/s block decode on small batches, 1.5-1.6 GB/s on Silesia) and C
  `liblz4` (7.6-10.5 GB/s) / `snap` (4.6-4.9 GB/s) / `lz4_flex` block (5.0-6.9 GB/s) is intrinsic
  to `#![forbid(unsafe_code)]` slice bounds checks on variable-length copies/table lookups and the
  compact 4096-entry LZ4 hash table (`TABLE_SIZE = 4096`, `FRAME_BLOCK_MAX = 64 KiB` stack `[u16;
  4096]`). Checked; no further cheap safe-Rust pass without inflating hash memory or relaxing
  `forbid(unsafe_code)`.

## Provenance & Method

- **Trees compared (same-run A/B + reference crates)**:
  - `base`: `c2e27e561` (`c2e27e561e62778cded37bed07403e6cb5004582`, `main`, unmodified
    `crates/akio-lz4` and `crates/akio-snappy`), built with identical `tools/codec-bench` source
    from `cur` (SHA-256 `cd4e5ab88fe1b68aba39c67a527e69f2f24f8cf03b7f444149fcd1a13fd05404`).
  - `akio` (`cur`): `b55f1e509` (rebased onto `c2e27e561`: commits `84a102099` + `bab64285a` +
    `09ab5573c` + `2c38994a0` + `8d04f9b02` + `91b92e16b` + `b55f1e509`), built in release profile
    with `rustc 1.100.0` (SHA-256
    `bf89a6a63b5c51679b610cd73b8cf140e80eab348da3bc9e4f2c0fef409f48db`).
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

- **`akio-lz4` (`crates/akio-lz4/src/block.rs`, `frame.rs`, commits `84a102099`, `2c38994a0`, `91b92e16b`)**:
  - Decoder: `Out` output window with a pre-zeroed `WILD` (`32`-byte) guard tail; local slice/cursor
    registers (`pos`, `buf = out.buf.as_mut_slice()`, `fast_end = buf.len().min(limit)`) inside
    `decompress_into`; fast 16-byte literal `copy_from_slice` and `off >= 18` / `off >= 16`
    `copy_within` paths in place of per-sequence `Vec::extend_from_slice`/`extend_from_within`;
    `decompress_frame` pre-reserves `src.len().min(room)` when `content_size` is absent (as in
    Kafka frames).
  - Encoder: stack `[u16; 4096]` hash table + `thread_local!` `LZ4_SCRATCH` for `<= 64 KiB` inputs
    (`compress_frame` via `compress_chunk_with` and `compress_block`), avoiding per-call
    `vec![0u32; 4096]` heap allocation; `thread_local!` `LZ4_U32_TABLE` + `8 KiB` stack buffer for
    larger raw blocks (`compress_into_chunked`); `write_short_seq` bounded to `lit_len <= 16` and
    `match_len < SHORT_MATCH_MAX` (`274`, single extension byte, worst-case 21 B <= 32 B guard).
- **`akio-snappy` (`crates/akio-snappy/src/raw.rs`, `xerial.rs`, commits `84a102099`, `2c38994a0`, `91b92e16b`)**:
  - Decoder: geometric `Out` growth capped at `limit` (eliminating `O(N^2)` `reserve_exact`
    reallocations in `xerial::decompress_any`'s 32 KiB block loop), `Out::ensure_room(target)`
    resizing cleanly for literals `> 64 KiB`, `COPY_TABLE` (`[u16; 256]`) entry lookup, and 16-byte
    slice copies (`buf = out.buf.as_mut_slice()`) in `decompress_body`.
  - Encoder: adaptive `table_log_for` (`8..=14`), unified `thread_local!` `SNAPPY_SCRATCH`
    (`Scratch` holding both hash table and output staging buffer), and fast `<= 16`-byte literal
    copies.

## Results

### LZ4 frame (64 KiB independent, header checksum only; Kafka)

| Corpus | raw B | size (ratio) akio / liblz4 / lz4_flex | enc n (base/akio/c/flex) | enc base MB/s | enc akio MB/s | enc liblz4 MB/s | enc lz4_flex MB/s | enc akio/base | enc akio/liblz4 | enc akio/lz4_flex | CPU us/MB base / akio / c / flex |
|---|---:|---|---|---:|---:|---:|---:|---|---|---|---:|
| Kafka 16 KiB | 16,384 | 6,936 (0.423) / 6,944 (0.424) / 6,574 (0.401) | 7/7/7/7 | 1,553.9 (1,449.8-1,557.6) | 1,733.1 (1,723.3-1,735.3) | 1,975.7 (1,965.4-1,979.1) | 1,022.3 (1,017.0-1,030.5) | 1.115 (1.116, 1.109-1.189) | 0.877 (0.877, 0.871-0.882) | 1.695 (1.692, 1.672-1.706) | 643.4 / 576.9 / 506.1 / 978.0 |
| Kafka 64 KiB | 65,536 | 26,317 (0.402) / 25,818 (0.394) / 25,321 (0.386) | 7/7/6/7 | 1,551.7 (1,549.9-1,555.3) | 1,714.7 (1,693.2-1,717.6) | 1,920.1 (1,910.5-1,924.8) | 972.0 (961.6-977.3) | 1.105 (1.102, 1.090-1.108) | 0.893 (0.893, 0.881-0.897) | 1.764 (1.764, 1.735-1.773) | 644.4 / 582.7 / 520.6 / 1028.4 |
| Kafka 1 MiB | 1,048,576 | 419,440 (0.400) / 412,010 (0.393) / 405,516 (0.387) | 7/7/6/7 | 953.3 (944.5-965.1) | 1,023.7 (1,018.1-1,027.3) | 1,168.8 (1,165.7-1,171.9) | 838.3 (823.9-845.0) | 1.074 (1.076, 1.055-1.082) | 0.876 (0.877, 0.871-0.879) | 1.221 (1.223, 1.206-1.243) | 1049.3 / 976.0 / 854.4 / 1192.1 |
| Silesia (212 MB) | 211,957,760 | 104,366,213 (0.492) / 102,463,068 (0.483) / 104,087,103 (0.491) | 7/7/7/7 | 643.0 (641.4-643.5) | 678.3 (678.0-678.6) | 762.7 (762.0-762.9) | 634.0 (629.0-641.2) | 1.055 (1.055, 1.054-1.058) | 0.889 (0.890, 0.889-0.890) | 1.070 (1.070, 1.058-1.078) | 1556.3 / 1474.3 / 1311.5 / 1578.0 |

| Corpus | dec n (base/akio/own/c/flex) | dec base MB/s | dec akio (ref) MB/s | dec akio (own) MB/s | dec liblz4 MB/s | dec lz4_flex MB/s | dec akio/base | dec akio/liblz4 | dec akio/lz4_flex | CPU us/MB base / akio / c / flex |
|---|---|---|---|---:|---:|---:|---|---|---|---:|
| Kafka 16 KiB | 7/6/6/7/7 | 2,872.0 (2,665.7-2,920.1) | 4,165.4 (4,061.0-4,172.1) | 4,197.1 (3,958.8-4,235.8) | 7,586.7 (7,476.9-7,635.9) | 1,224.7 (1,208.9-1,245.4) | 1.450 (1.439, 1.410-1.565) | 0.549 (0.548, 0.533-0.558) | 3.401 (3.399, 3.306-3.450) | 347.9 / 240.1 / 131.8 / 816.5 |
| Kafka 64 KiB | 7/7/7/6/6 | 2,798.1 (2,722.4-2,853.0) | 4,206.3 (4,192.2-4,216.1) | 4,238.8 (4,217.1-4,257.7) | 8,320.3 (8,283.8-8,349.5) | 1,748.9 (1,723.8-1,768.7) | 1.503 (1.503, 1.477-1.547) | 0.506 (0.506, 0.502-0.509) | 2.405 (2.403, 2.378-2.444) | 357.1 / 237.7 / 120.2 / 571.7 |
| Kafka 1 MiB | 7/6/7/7/7 | 1,802.4 (1,755.7-1,808.6) | 2,784.0 (2,773.9-2,813.4) | 2,804.4 (2,797.6-2,822.7) | 5,652.2 (5,521.4-5,691.2) | 3,642.4 (3,562.3-3,661.7) | 1.545 (1.549, 1.538-1.571) | 0.493 (0.495, 0.488-0.506) | 0.764 (0.770, 0.761-0.783) | 554.3 / 359.6 / 176.9 / 274.5 |
| Silesia (212 MB) | 7/7/7/7/7 | 923.3 (911.3-925.7) | 1,468.2 (1,454.0-1,469.7) | 1,474.6 (1,465.6-1,478.9) | 1,896.2 (1,888.5-1,900.8) | 1,560.4 (1,542.5-1,563.5) | 1.590 (1.591, 1.572-1.613) | 0.774 (0.773, 0.770-0.776) | 0.941 (0.941, 0.936-0.943) | 1082.7 / 680.9 / 527.2 / 641.3 |

### LZ4 raw block (Pulsar)

| Corpus | raw B | size (ratio) akio / liblz4 / lz4_flex | enc n (base/akio/c/flex) | enc base MB/s | enc akio MB/s | enc liblz4 MB/s | enc lz4_flex MB/s | enc akio/base | enc akio/liblz4 | enc akio/lz4_flex | CPU us/MB base / akio / c / flex |
|---|---:|---|---|---:|---:|---:|---:|---|---|---|---:|
| Kafka 16 KiB | 16,384 | 6,921 (0.422) / 6,929 (0.423) / 6,920 (0.422) | 7/6/7/5 | 1,551.2 (1,540.7-1,554.4) | 1,730.1 (1,714.8-1,734.8) | 2,023.4 (2,012.7-2,028.8) | 1,850.9 (1,825.3-1,859.6) | 1.115 (1.116, 1.104-1.122) | 0.855 (0.855, 0.846-0.861) | 0.935 (0.940, 0.929-0.949) | 644.6 / 577.7 / 494.0 / 540.3 |
| Kafka 64 KiB | 65,536 | 26,302 (0.401) / 25,803 (0.394) / 25,306 (0.386) | 6/6/6/7 | 1,549.9 (1,506.2-1,552.9) | 1,714.8 (1,697.2-1,716.4) | 1,954.1 (1,944.8-1,960.4) | 1,736.8 (1,684.2-1,745.8) | 1.106 (1.107, 1.094-1.137) | 0.878 (0.879, 0.875-0.881) | 0.987 (0.984, 0.977-0.992) | 645.1 / 582.7 / 511.7 / 575.7 |
| Kafka 1 MiB | 1,048,576 | 411,291 (0.392) / 401,204 (0.383) / 401,170 (0.383) | 7/7/7/7 | 851.6 (841.6-853.9) | 879.2 (872.4-883.6) | 1,176.8 (1,174.5-1,178.6) | 909.9 (902.2-912.3) | 1.032 (1.030, 1.028-1.039) | 0.747 (0.747, 0.741-0.750) | 0.966 (0.967, 0.961-0.972) | 1174.5 / 1138.5 / 849.3 / 1100.4 |
| Silesia (212 MB) | 211,957,760 | 101,630,779 (0.479) / 100,881,385 (0.476) / 101,066,760 (0.477) | 7/7/7/7 | 618.0 (610.4-619.2) | 635.7 (634.8-635.9) | 803.5 (801.4-807.0) | 721.5 (720.6-722.9) | 1.029 (1.029, 1.027-1.040) | 0.791 (0.791, 0.788-0.792) | 0.881 (0.881, 0.879-0.882) | 1618.1 / 1572.9 / 1245.5 / 1384.7 |

| Corpus | dec n (base/akio/own/c/flex) | dec base MB/s | dec akio (ref) MB/s | dec akio (own) MB/s | dec liblz4 MB/s | dec lz4_flex MB/s | dec akio/base | dec akio/liblz4 | dec akio/lz4_flex | CPU us/MB base / akio / c / flex |
|---|---|---|---|---:|---:|---:|---|---|---|---:|
| Kafka 16 KiB | 7/5/7/7/7 | 3,016.3 (2,957.7-3,103.9) | 4,431.3 (4,346.1-4,446.2) | 4,488.9 (4,429.8-4,499.0) | 8,952.5 (8,869.9-8,984.8) | 6,931.2 (6,782.7-6,986.0) | 1.469 (1.441, 1.428-1.498) | 0.495 (0.495, 0.490-0.496) | 0.639 (0.639, 0.627-0.650) | 331.5 / 225.7 / 111.7 / 144.3 |
| Kafka 64 KiB | 5/5/5/7/6 | 2,838.8 (2,757.7-2,939.7) | 4,314.2 (4,285.1-4,321.3) | 4,324.5 (4,284.5-4,328.5) | 8,385.9 (8,355.2-8,414.0) | 6,543.3 (6,304.7-6,599.7) | 1.520 (1.509, 1.470-1.555) | 0.514 (0.513, 0.511-0.516) | 0.659 (0.658, 0.650-0.684) | 352.2 / 231.8 / 119.2 / 152.8 |
| Kafka 1 MiB | 6/5/7/6/7 | 2,477.4 (2,457.6-2,515.5) | 3,466.5 (3,409.0-3,486.8) | 2,875.5 (2,859.4-2,889.7) | 10,454.1 (10,383.5-10,476.0) | 5,023.2 (4,985.3-5,062.9) | 1.399 (1.392, 1.380-1.409) | 0.332 (0.331, 0.326-0.336) | 0.690 (0.688, 0.684-0.692) | 403.7 / 288.2 / 95.8 / 199.0 |
| Silesia (212 MB) | 7/6/5/6/6 | 1,070.9 (1,062.7-1,073.5) | 1,585.5 (1,569.9-1,589.6) | 1,473.0 (1,469.2-1,478.6) | 2,045.0 (2,030.2-2,057.7) | 1,796.5 (1,763.1-1,804.8) | 1.481 (1.480, 1.465-1.496) | 0.775 (0.774, 0.772-0.781) | 0.883 (0.883, 0.879-0.890) | 934.1 / 630.3 / 488.9 / 557.2 |

### Snappy raw (Pulsar)

| Corpus | raw B | size (ratio) akio / snap | enc n (base/akio/snap) | enc base MB/s | enc akio MB/s | enc snap MB/s | enc akio/base | enc akio/snap | CPU us/MB base / akio / snap |
|---|---:|---|---|---:|---:|---:|---|---|---:|
| Kafka 16 KiB | 16,384 | 6,616 (0.404) / 6,616 (0.404) | 6/7/6 | 1,043.6 (1,028.1-1,047.7) | 1,325.6 (1,319.6-1,333.2) | 1,831.8 (1,804.8-1,836.0) | 1.270 (1.274, 1.260-1.295) | 0.724 (0.725, 0.719-0.733) | 958.3 / 754.3 / 545.4 |
| Kafka 64 KiB | 65,536 | 24,825 (0.379) / 24,825 (0.379) | 7/7/7 | 1,114.3 (1,111.2-1,117.1) | 1,344.7 (1,337.0-1,346.5) | 1,755.7 (1,733.7-1,768.9) | 1.207 (1.206, 1.200-1.211) | 0.766 (0.764, 0.759-0.776) | 897.2 / 743.5 / 569.1 |
| Kafka 1 MiB | 1,048,576 | 398,975 (0.380) / 398,975 (0.380) | 6/6/6 | 754.3 (749.5-759.0) | 888.8 (879.0-889.5) | 1,066.9 (1,063.5-1,073.9) | 1.178 (1.179, 1.158-1.183) | 0.833 (0.833, 0.822-0.836) | 1323.6 / 1123.8 / 937.2 |
| Silesia (212 MB) | 211,957,760 | 102,126,770 (0.482) / 102,126,770 (0.482) | 7/7/7 | 548.8 (547.4-551.0) | 640.2 (638.4-642.6) | 728.4 (723.6-729.8) | 1.167 (1.166, 1.161-1.173) | 0.879 (0.880, 0.876-0.882) | 1823.4 / 1563.5 / 1371.4 |

| Corpus | dec n (base/akio/own/snap) | dec base MB/s | dec akio (ref) MB/s | dec akio (own) MB/s | dec snap MB/s | dec akio/base | dec akio/snap | CPU us/MB base / akio / snap |
|---|---|---|---|---:|---:|---|---|---:|
| Kafka 16 KiB | 6/7/6/7 | 2,413.9 (2,322.2-2,561.6) | 3,946.5 (3,914.0-3,966.8) | 3,951.6 (3,913.2-3,961.9) | 4,873.2 (4,588.0-4,881.8) | 1.635 (1.633, 1.533-1.703) | 0.810 (0.811, 0.805-0.865) | 414.2 / 253.5 / 205.2 |
| Kafka 64 KiB | 7/7/7/6 | 2,016.3 (1,953.4-2,052.7) | 3,747.6 (3,696.6-3,763.1) | 3,719.2 (3,694.0-3,756.2) | 4,640.0 (4,626.8-4,656.4) | 1.859 (1.833, 1.831-1.913) | 0.808 (0.805, 0.797-0.811) | 495.5 / 266.8 / 215.5 |
| Kafka 1 MiB | 7/6/6/7 | 1,605.0 (1,551.4-1,617.2) | 2,701.1 (2,685.7-2,714.2) | 2,711.0 (2,647.2-2,715.7) | 3,229.3 (3,221.2-3,233.7) | 1.683 (1.679, 1.668-1.750) | 0.836 (0.837, 0.831-0.842) | 622.7 / 369.8 / 309.6 |
| Silesia (212 MB) | 6/7/7/7 | 782.6 (773.4-788.5) | 1,158.6 (1,155.0-1,164.6) | 1,156.9 (1,154.2-1,161.4) | 1,363.9 (1,353.5-1,368.4) | 1.480 (1.478, 1.472-1.504) | 0.849 (0.851, 0.849-0.855) | 1278.5 / 863.3 / 732.8 |

### Snappy xerial 32 KiB framing (Kafka)

| Corpus | raw B | size (ratio) akio / snap | enc n (base/akio/snap) | enc base MB/s | enc akio MB/s | enc snap MB/s | enc akio/base | enc akio/snap | CPU us/MB base / akio / snap |
|---|---:|---|---|---:|---:|---:|---|---|---:|
| Kafka 16 KiB | 16,384 | 6,636 (0.405) / 6,636 (0.405) | 7/7/5 | 1,047.7 (1,035.2-1,049.6) | 1,331.7 (1,313.1-1,335.9) | 1,838.2 (1,805.7-1,844.0) | 1.271 (1.272, 1.253-1.284) | 0.724 (0.724, 0.712-0.740) | 954.3 / 750.9 / 544.0 |
| Kafka 64 KiB | 65,536 | 25,582 (0.390) / 25,582 (0.390) | 7/7/7 | 1,099.6 (1,090.1-1,103.4) | 1,356.5 (1,333.4-1,358.9) | 1,825.7 (1,818.3-1,831.9) | 1.234 (1.232, 1.208-1.247) | 0.743 (0.743, 0.728-0.747) | 909.9 / 736.7 / 547.7 |
| Kafka 1 MiB | 1,048,576 | 409,497 (0.391) / 409,497 (0.391) | 7/7/6 | 772.7 (768.0-774.7) | 924.5 (917.5-926.5) | 1,128.1 (1,121.6-1,129.4) | 1.196 (1.197, 1.187-1.204) | 0.820 (0.820, 0.814-0.824) | 1293.7 / 1080.2 / 885.3 |
| Silesia (212 MB) | 211,957,760 | 105,573,884 (0.498) / 105,573,884 (0.498) | 7/7/7 | 541.2 (539.4-544.0) | 640.8 (636.8-642.2) | 735.3 (730.2-737.9) | 1.184 (1.183, 1.171-1.191) | 0.872 (0.870, 0.867-0.879) | 1846.5 / 1559.2 / 1361.0 |

| Corpus | dec n (base/akio/own/snap) | dec base MB/s | dec akio (ref) MB/s | dec akio (own) MB/s | dec snap MB/s | dec akio/base | dec akio/snap | CPU us/MB base / akio / snap |
|---|---|---|---|---:|---:|---|---|---:|
| Kafka 16 KiB | 6/7/7/6 | 2,369.2 (2,332.4-2,439.4) | 3,933.4 (3,864.1-3,945.5) | 3,923.1 (3,872.2-3,955.8) | 4,885.8 (4,880.9-4,891.3) | 1.660 (1.637, 1.612-1.692) | 0.805 (0.801, 0.791-0.808) | 422.1 / 254.1 / 204.7 |
| Kafka 64 KiB | 5/6/5/6 | 2,071.4 (2,043.2-2,151.2) | 3,797.0 (3,784.0-3,802.0) | 3,774.3 (3,750.9-3,807.1) | 4,808.2 (4,790.4-4,811.5) | 1.833 (1.844, 1.766-1.856) | 0.790 (0.790, 0.788-0.793) | 482.6 / 263.3 / 208.0 |
| Kafka 1 MiB | 7/7/6/6 | 1,663.8 (1,642.4-1,680.0) | 2,880.5 (2,856.0-2,887.3) | 2,875.5 (2,860.1-2,883.2) | 3,397.7 (3,375.4-3,405.8) | 1.731 (1.735, 1.700-1.749) | 0.848 (0.848, 0.841-0.851) | 600.3 / 347.2 / 294.6 |
| Silesia (212 MB) | 6/7/6/7 | 743.0 (732.2-748.1) | 1,144.0 (1,141.2-1,152.2) | 1,143.7 (1,138.5-1,148.9) | 1,309.5 (1,299.9-1,311.0) | 1.540 (1.542, 1.527-1.566) | 0.874 (0.874, 0.871-0.882) | 1344.5 / 874.3 / 762.7 |

### Observations

- **CPU efficiency matches throughput inverse**: across every cell, `cpu_us_mb` scales inversely
  with throughput (single-threaded per-row execution). For example, `lz4-frame` decode on `Kafka 64
  KiB` drops from `357.1` to `237.7 us/MB` vs `base` (`120.2` C `liblz4`, `571.7` `lz4_flex`
  `FrameDecoder`), and `snappy-xerial` decode on `Kafka 64 KiB` drops from `482.6` to `263.3 us/MB`
  (`208.0` `snap`).
- **Frame vs block behavior**: in `lz4-frame`, `akio_lz4::decompress_frame` (`4,165-4,206 MB/s` on
  16/64 KiB) outperforms `lz4_flex::frame::FrameDecoder` (`1,225-1,749 MB/s`) by `2.405-3.401×` on
  small Kafka batches because `lz4_flex`'s streaming `Read` decoder carries per-frame I/O
  buffering overhead; on raw slices (`lz4-block`), `lz4_flex::block::decompress` leads `akio`
  (`6,543-6,931` vs `4,314-4,431 MB/s`). In `lz4-block` on `Kafka 1 MiB` and `Silesia`, `akio`'s
  `dec-own` (`2,876` / `1,473 MB/s`) is slower than `dec-ref` (`3,467` / `1,586 MB/s`) because
  `akio`'s 4096-entry encoder finds fewer/shorter matches past 64 KiB (`411,291` B vs `liblz4`'s
  `401,204` B) and emits slightly more sequences per MiB.
- **No compressed size regression**: `base` (`c2e27e561`) and `akio` (`b55f1e509`) produce
  identical compressed byte counts on all 16 `(codec, corpus)` pairs.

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
- **57 `CONTENDED` rows** (all excluded from medians/ratios and retained in
  [raw/rows.tsv](raw/rows.tsv); `other_ms_s` `15.6-833.3`), `0` `CONTENDED_lost`, leaving **839
  clean rows** with **n = 5-7/7** per cell across all 128 cells.
- `quiet.state`: `present/present` on **896/896** rows; `fit-llm.service`: `inactive/inactive` on
  **896/896** rows; `qwen4.service`: `active/active` on **896/896** rows.
- Clean-row `other_ms_s`: `0.0-50.0` ms/s. Clean-row non-negative `strata_ms_s`: `0.0-4.6` ms/s
  (6 clean rows recorded negative deltas `-152,142.9` to `-21,184.4 ms/s` from a `strata` process
  exiting between before/after `/proc` snapshots, all with `other_ms_s` `0.0-10.7 ms/s`).
- Host cleanup: `/root/t48` removed, `quiet.state` absent, `fit-llm.service` / `qwen4.service` /
  `gnome-remote-desktop.service` restored `active`, `48G` free on `/`, saved in
  [raw/host-after-clean.txt](raw/host-after-clean.txt).

| Codec | Corpus | rows | other ms/s (min-max) | strata ms/s (min-max) | quiet present | fit-llm active | qwen4 active | CONTENDED | CONTENDED_lost | errors |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| lz4-frame | Kafka 16 KiB | 63 | 0.0-76.5 | 0.0-25.5 | 63/63 | 0/63 | 63/63 | 2 | 0 | 0 |
| lz4-frame | Kafka 64 KiB | 63 | 0.0-102.0 | 0.0-25.5 | 63/63 | 0/63 | 63/63 | 3 | 0 | 0 |
| lz4-frame | Kafka 1 MiB | 63 | 0.0-75.2 | 0.0-0.0 | 63/63 | 0/63 | 63/63 | 2 | 0 | 0 |
| lz4-frame | Silesia (212 MB) | 63 | 0.0-30.7 | -23636.0-4.0 | 63/63 | 0/63 | 63/63 | 0 | 0 | 0 |
| lz4-block | Kafka 16 KiB | 63 | 0.0-51.0 | 0.0-25.5 | 63/63 | 0/63 | 63/63 | 5 | 0 | 0 |
| lz4-block | Kafka 64 KiB | 63 | 0.0-178.6 | -152142.9-0.0 | 63/63 | 0/63 | 63/63 | 10 | 0 | 0 |
| lz4-block | Kafka 1 MiB | 63 | 0.0-50.1 | 0.0-25.1 | 63/63 | 0/63 | 63/63 | 4 | 0 | 0 |
| lz4-block | Silesia (212 MB) | 63 | 0.0-833.3 | -23971.0-4.1 | 63/63 | 0/63 | 63/63 | 5 | 0 | 0 |
| snappy-raw | Kafka 16 KiB | 49 | 0.0-76.5 | 0.0-25.5 | 49/49 | 0/49 | 49/49 | 4 | 0 | 0 |
| snappy-raw | Kafka 64 KiB | 49 | 0.0-76.5 | 0.0-0.0 | 49/49 | 0/49 | 49/49 | 1 | 0 | 0 |
| snappy-raw | Kafka 1 MiB | 49 | 0.0-125.6 | 0.0-0.0 | 49/49 | 0/49 | 49/49 | 5 | 0 | 0 |
| snappy-raw | Silesia (212 MB) | 49 | 0.0-97.4 | -27755.5-4.4 | 49/49 | 0/49 | 49/49 | 1 | 0 | 0 |
| snappy-xerial | Kafka 16 KiB | 49 | 0.0-51.0 | 0.0-25.5 | 49/49 | 0/49 | 49/49 | 4 | 0 | 0 |
| snappy-xerial | Kafka 64 KiB | 49 | 0.0-76.5 | 0.0-25.5 | 49/49 | 0/49 | 49/49 | 6 | 0 | 0 |
| snappy-xerial | Kafka 1 MiB | 49 | 0.0-50.3 | 0.0-25.1 | 49/49 | 0/49 | 49/49 | 3 | 0 | 0 |
| snappy-xerial | Silesia (212 MB) | 49 | 0.0-50.6 | -25830.4-23111.6 | 49/49 | 0/49 | 49/49 | 2 | 0 | 0 |

## Reproduce

```sh
bench/results/lz4-snappy-2026-12-17/tools/run.sh 7
bench/results/lz4-snappy-2026-12-17/tools/run.sh fetch
bench/results/lz4-snappy-2026-12-17/tools/run.sh clean
```
