# M15-T47: `akio-socks`'s tunnels pass a half-close on; early data passed on when the upstream opens (ADR-191 phase 3, akit A312)

**Reported window: one `quiet.sh` window on the benchmark host (`gpu51`, `192.168.1.3`),
2026-12-17 16:41:28-16:50:47 local (08:41:28-08:50:47 UTC). Final set: 330/330 rows, 0
failed/zero-rate rows, 0 retries, 0 errors, 37 rows CONTENDED (kept in `raw/rows.tsv`, labels
kept, excluded from medians and ratios), 0 CONTENDED_lost, 293 clean rows, clean `n` per cell
2-5 (minimum 2 across all 66 cells), no rerun.** **base** = `575ab8fe0` (`ddeac74cd^`, the tree
right before ADR-191 phase 3 / A312), **feat** = `ddeac74cd` (`akio-socks, akio-http, akio-turn:
tunnels pass a half-close on (A312)`), **cur** = the branch tree (main `ec09a8f2e` + this
harness; runner commit `795e69c6f`). None of the three is called `main`. Later main work is cur
drift, not `ddeac74cd`: M15-T18 (`3f294a06a`, which cached `Arc<Relay>` on the handler so client
reads skip `Slot::conn`), ADR-240 (`15e573621`), ADR-233 `LoopConn` shrinkage, and the rest of
main through `ec09a8f2e`.

## What was measured

- The ADR-191 phase 3 / A312 change is one commit, **`ddeac74cd`**: HTTP/1 `CONNECT` tunnels,
  SOCKS sessions and upstreams override `on_eof` and call `Relay::eof` (`ProxyConfig::half_close`
  / `Socks::half_close`, default `true`), `akio-http` adds `RawHandler::on_eof` and
  `RawConn::shutdown_write_after_send`, and early data plus any meanwhile client EOF move into
  `Slot::early: Mutex<Early>` + `Slot::half_close: bool` (replacing HTTP `CONNECT` `Tunnel`'s
  `pending: Vec<u8>`) so they are flushed when the upstream opens.
- 24 scenarios × tree set × 5 rounds = 330 rows, rotating scenario and tree order, pinned to
  CPUs 2-9 (`taskset -c 2-9`, `ulimit -n 65536`), 2 proxy I/O threads over loopback, one quiet
  window:
  - **base/feat/cur (18 scenarios × 3 trees × 5 rounds = 270 rows)**:
    - `socks-bulk-{ws,el,uring}` and `connect-bulk-{ws,el,uring}`: 8 clients upload 256 KiB
      writes through a 2-thread proxy to a sink (0.5 s warm-up, 2 s measured); Gbit/s and
      process CPU-s per GB (`/proc/self/task`).
    - `socks-echo-{ws,el,uring}` and `connect-echo-{ws,el,uring}`: 32 clients do 64 B round
      trips through a 2-thread proxy to a 2-thread epoll echo server (0.5 s warm-up, 2 s
      measured); round trips/s and process CPU-us per round trip.
    - `socks-mem-{ws,el,uring}` and `connect-mem-{ws,el,uring}`: 2,000 idle tunnels (after 1
      warm-up tunnel, each verified with 4-byte `ping`/`pong`); process RSS bytes/tunnel
      (`/proc/self/statm`), counting-allocator live heap bytes/tunnel, and allocs/tunnel.
  - **feat/cur only (6 scenarios × 2 trees × 5 rounds = 60 rows)**:
    - `socks-halfclose-{ws,el,uring}` and `connect-halfclose-{ws,el,uring}`: 16 client threads
      complete 2,000 tunnels where each client sends its pipelined handshake + 64 B early
      payload + `shutdown(Write)` before reading the proxy reply and verifies the exact 64 B
      reply from an `on_eof`-only upstream (`base` closes on client EOF instead of forwarding
      early data and half-close); tunnels/s and process CPU-us per tunnel.
- **Harness (zero source difference across trees)**: `socks-halfclose-bench.rs` (default System
  allocator, zero instrumentation overhead) and `socks-halfclose-mem.rs` (separate binary with
  `Counting` global allocator) use only APIs present at `base`, so the exact same source files
  compile in `base`, `feat` and `cur`.
- **Hygiene and runner**: short per-row processes (`tools/row.sh`) under the resumable split
  driver (`tools/go.sh`, `window.sh`, `driver.sh`), rows appended immediately, up to 2 retries
  (0 occurred), fixed `CONTENDED` (`fit-llm` active, or `qwen4` active and `strata > 20 ms/s`,
  or `other > 50 ms/s`) and `CONTENDED_lost` (`quiet.state` missing or `fit-llm` active) rules.
  Contended rows remain in `raw/rows.tsv` and are excluded from medians and ratios.

## Result

`raw/rows.tsv` (330 rows, 293 clean); the tables below are `raw/summary.md`.

### Bulk and 64 B echo (base / feat / cur)

| Scenario | n (base/feat/cur) | base | feat | cur | feat/base ratio of medians | feat/base same-round median (min-max) | cur/base ratio of medians | cur/base same-round median (min-max) | CPU (s/GB or us/rt) base / feat / cur |
|---|---:|---:|---:|---:|---:|---|---:|---|---|
| SOCKS5 bulk, work stealing (Gbit/s) | 5/4/3 | 64.36 (63.62-65.72) | 64.89 (63.68-65.95) | 63.52 (62.61-64.39) | 1.008 | 1.014 (0.969-1.027) | 0.987 | 0.983 (0.975-0.987) | 0.442 / 0.444 / 0.450 |
| SOCKS5 bulk, event loops (Gbit/s) | 4/5/4 | 63.81 (63.59-64.38) | 63.70 (63.40-65.31) | 63.87 (62.98-65.03) | 0.998 | 0.996 (0.988-1.027) | 1.001 | 1.008 (0.998-1.018) | 0.449 / 0.449 / 0.447 |
| SOCKS5 bulk, io_uring (Gbit/s) | 2/5/5 | 34.87 (34.75-34.99) | 34.80 (34.25-35.81) | 35.12 (34.44-36.22) | 0.998 | 1.007 (0.991-1.023) | 1.007 | 1.020 (1.006-1.035) | 0.810 / 0.818 / 0.812 |
| SOCKS5 64 B echo, work stealing (rt/s) | 5/5/5 | 182,916 (182,218-185,679) | 182,945 (181,727-187,053) | 183,531 (182,938-187,082) | 1.000 | 1.000 (0.990-1.007) | 1.003 | 1.004 (1.002-1.009) | 24.85 / 24.95 / 24.59 |
| SOCKS5 64 B echo, event loops (rt/s) | 5/5/5 | 189,171 (187,964-194,572) | 191,032 (189,471-196,245) | 191,066 (189,530-193,048) | 1.010 | 1.009 (1.004-1.016) | 1.010 | 1.004 (0.992-1.017) | 23.76 / 23.66 / 23.55 |
| SOCKS5 64 B echo, io_uring (rt/s) | 5/5/5 | 205,064 (203,380-209,858) | 204,758 (203,696-208,736) | 203,304 (202,360-209,385) | 0.999 | 1.002 (0.995-1.004) | 0.991 | 0.997 (0.991-0.999) | 23.20 / 23.32 / 23.28 |
| HTTP CONNECT bulk, work stealing (Gbit/s) | 5/5/5 | 65.00 (63.76-65.85) | 64.98 (63.01-66.71) | 64.18 (63.96-64.76) | 1.000 | 1.013 (0.957-1.016) | 0.987 | 0.986 (0.975-1.015) | 0.438 / 0.435 / 0.446 |
| HTTP CONNECT bulk, event loops (Gbit/s) | 5/5/5 | 65.01 (63.75-66.66) | 64.88 (63.69-65.47) | 65.26 (64.74-66.43) | 0.998 | 0.993 (0.973-1.000) | 1.004 | 1.002 (0.991-1.016) | 0.434 / 0.437 / 0.433 |
| HTTP CONNECT bulk, io_uring (Gbit/s) | 5/5/5 | 35.04 (34.49-35.88) | 34.91 (34.37-35.34) | 35.75 (34.56-36.09) | 0.996 | 0.996 (0.985-0.997) | 1.020 | 1.023 (0.982-1.030) | 0.810 / 0.814 / 0.794 |
| HTTP CONNECT 64 B echo, work stealing (rt/s) | 5/5/5 | 182,274 (181,349-186,105) | 182,179 (181,346-185,630) | 183,416 (182,172-186,817) | 0.999 | 0.999 (0.997-1.003) | 1.006 | 1.004 (0.999-1.011) | 24.93 / 24.93 / 24.65 |
| HTTP CONNECT 64 B echo, event loops (rt/s) | 5/5/5 | 188,843 (188,502-191,375) | 189,351 (188,126-192,995) | 190,586 (188,692-192,864) | 1.003 | 1.000 (0.998-1.022) | 1.009 | 1.006 (0.996-1.021) | 23.67 / 23.85 / 23.64 |
| HTTP CONNECT 64 B echo, io_uring (rt/s) | 5/5/5 | 203,959 (202,464-206,775) | 203,172 (202,526-207,398) | 202,236 (201,218-205,074) | 0.996 | 0.997 (0.982-1.022) | 0.992 | 0.992 (0.977-1.003) | 23.44 / 23.48 / 23.42 |

### Memory per idle tunnel (2,000 tunnels; base / feat / cur)

| Scenario | n (base/feat/cur) | RSS B/tunnel base / feat / cur | RSS feat-base (B) | Heap B/tunnel base / feat / cur | Heap feat-base (B) | Allocs/tunnel base / feat / cur |
|---|---:|---|---:|---|---:|---|
| SOCKS5 memory, work stealing (2,000 tunnels) | 5/4/5 | 3,910 / 3,957 / 3,908 | +47 | 3,692.7 / 3,740.4 / 3,718.0 | +47.7 | 27.90 / 27.90 / 23.36 |
| SOCKS5 memory, event loops (2,000 tunnels) | 5/5/5 | 3,734 / 3,781 / 3,703 | +47 | 3,458.8 / 3,506.9 / 3,494.5 | +48.1 | 19.03 / 19.03 / 15.03 |
| SOCKS5 memory, io_uring (2,000 tunnels) | 4/5/5 | 3,962 / 4,010 / 3,844 | +48 | 3,773.7 / 3,819.3 / 3,687.9 | +45.7 | 26.36 / 26.34 / 21.89 |
| HTTP CONNECT memory, work stealing (2,000 tunnels) | 4/4/4 | 4,231 / 4,262 / 4,081 | +31 | 3,949.4 / 3,973.4 / 3,862.9 | +24.0 | 35.23 / 35.20 / 30.49 |
| HTTP CONNECT memory, event loops (2,000 tunnels) | 5/5/5 | 4,047 / 4,080 / 3,850 | +33 | 3,714.6 / 3,738.9 / 3,606.0 | +24.3 | 26.03 / 26.03 / 22.03 |
| HTTP CONNECT memory, io_uring (2,000 tunnels) | 4/5/5 | 4,228 / 4,256 / 4,078 | +28 | 3,989.4 / 4,011.2 / 3,789.5 | +21.8 | 33.57 / 33.53 / 29.04 |

### Early data + half-close (new behavior; feat / cur only)

| Scenario (new behavior; feat/cur only) | n (feat/cur) | feat | cur | cur/feat ratio of medians | cur/feat same-round median (min-max) | CPU us/tunnel feat / cur |
|---|---:|---:|---:|---:|---|---|
| SOCKS5 early+half-close, work stealing (tunnels/s) | 3/2 | 23,659 (23,615-23,718) | 23,996 (23,986-24,005) | 1.014 | 1.015 (1.015-1.015) | 105.00 / 107.50 |
| SOCKS5 early+half-close, event loops (tunnels/s) | 3/4 | 23,146 (23,051-23,155) | 23,530 (23,493-23,635) | 1.017 | 1.019 (1.017-1.021) | 105.00 / 100.00 |
| SOCKS5 early+half-close, io_uring (tunnels/s) | 3/4 | 26,057 (26,021-26,185) | 26,330 (26,262-26,495) | 1.010 | 1.010 (1.003-1.013) | 95.00 / 95.00 |
| HTTP CONNECT early+half-close, work stealing (tunnels/s) | 3/3 | 30,497 (29,282-31,781) | 25,552 (25,472-25,633) | 0.838 | 0.821 (0.807-0.835) | 95.00 / 95.00 |
| HTTP CONNECT early+half-close, event loops (tunnels/s) | 3/3 | 30,985 (30,764-31,168) | 24,979 (24,892-25,472) | 0.806 | 0.802 (0.799-0.806) | 90.00 / 95.00 |
| HTTP CONNECT early+half-close, io_uring (tunnels/s) | 3/3 | 35,239 (34,683-35,593) | 28,096 (27,768-28,335) | 0.797 | 0.789 (0.788-0.789) | 75.00 / 90.00 |

### Analysis

- **Bulk and 64 B echo show no measurable cost from `ddeac74cd` on either protocol or any
  backend.** Across all 12 `bulk` and `echo` cells (SOCKS5 and HTTP `CONNECT` × work stealing,
  event loops and io_uring), `feat/base` ratio of medians lies in **0.996-1.010** (same-round
  medians **0.993-1.014**), and process CPU (`s/GB` for bulk, `us/rt` for echo) stays within
  ~1% (`0.442/0.444`, `0.449/0.449`, `0.810/0.818` s/GB on SOCKS5 bulk; `0.438/0.435`,
  `0.434/0.437`, `0.810/0.814` s/GB on HTTP `CONNECT` bulk; `24.85/24.95`, `23.76/23.66`,
  `23.20/23.32` us/rt on SOCKS5 echo; `24.93/24.93`, `23.67/23.85`, `23.44/23.48` us/rt on HTTP
  `CONNECT` echo). On `base` and `feat` the hot relaying path still takes `Slot::conn`'s lock
  once per client read as before; `Slot::early` is never locked once the upstream is open.
- **Memory per idle tunnel grows by exactly the new `Slot` fields (+48 B SOCKS5, +24 B HTTP
  `CONNECT`), with zero extra allocations.** `ddeac74cd` adds `early: Mutex<Early>` (`Early {
  buf: Vec<u8>, eof: bool }` + `Mutex`, 40 B) and `half_close: bool` (+8 B aligned = **+48 B**
  inside `Arc<Slot>`).
  - On **SOCKS5**, live heap grows **+45.7 to +48.1 B/tunnel** and RSS **+47 to +48 B/tunnel**
    (+1.2-1.3% of ~3.7-4.0 KiB/tunnel), allocations unchanged (`27.90/27.90`, `19.03/19.03`,
    `26.36/26.34`).
  - On **HTTP `CONNECT`**, `ddeac74cd` also removed `Tunnel::pending: Vec<u8>` (**-24 B**) when
    early data moved into `Slot::early`, so net live heap grows by **+21.8 to +24.3 B/tunnel**
    and RSS by **+28 to +33 B/tunnel** (+0.7-0.8% of ~4.0-4.2 KiB/tunnel), allocations unchanged
    (`35.23/35.20`, `26.03/26.03`, `33.57/33.53`).
  - On **`cur`** (later main work: ADR-233 `LoopConn` shrinkage, M15-T18, etc.), RSS sits
    **below `base`** on all 6 cells (`-2` to `-197` B; SOCKS5 RSS `3,908 / 3,703 / 3,844` B;
    HTTP `CONNECT` RSS `4,081 / 3,850 / 4,078` B) and live heap sits **below `feat`** on all 6
    cells (`-12.4` to `-221.7` B) and below `base` on 4 of 6 cells (SOCKS5 io_uring `-85.8` B
    and all 3 HTTP `CONNECT` cells `-86.5 / -108.6 / -199.9` B), while SOCKS5 work stealing
    (`+25.3` B, `3,718.0` vs `3,692.7`) and event loops (`+35.7` B, `3,494.5` vs `3,458.8`)
    remain slightly above `base`, with ~4 fewer allocations per tunnel across all 6 cells.
- **Early data + half-close (`feat/cur` only)**: every single row completed all 2,000 tunnels
  with 0 errors (early payload buffered in `Slot::early`, flushed on upstream open, client EOF
  forwarded via `Relay::eof`, full reply received). SOCKS5 runs at **23.1k-26.1k tunnels/s** on
  `feat` and **23.5k-26.3k** on `cur` (`cur/feat` 1.010-1.017). HTTP `CONNECT` runs at
  **30.5k-35.2k tunnels/s** on `feat` and **25.0k-28.1k** on `cur` (`cur/feat` 0.797-0.838, CPU
  95/95, 90/95, 75/90 us/tunnel): this ~16-20% difference is later **cur drift** on the HTTP/1
  `CONNECT` handshake/teardown path in `akio-http` (not `ddeac74cd`, and outside M15-T47's
  scope).
- **cur/base drift on `bulk`/`echo` (later work, not `ddeac74cd`)**: all 12 `cur/base` ratios
  remain within **0.987-1.020**.
- **Decision**: ADR-191 phase 3 (`ddeac74cd`) has no measurable throughput or CPU cost across
  SOCKS5 and HTTP `CONNECT` bulk and 64 B echo on work stealing, event loops and io_uring
  (`feat/base` 0.996-1.010 across all 12 cells), and adds only +47-48 B RSS (+46-48 B heap) per
  SOCKS5 tunnel and +28-33 B RSS (+22-24 B heap) per HTTP `CONNECT` tunnel with 0 extra
  allocations — inherent to holding `Slot::early: Mutex<Early>` + `half_close: bool` for early
  data and half-close (in `cur`, RSS is below `base` on all 6 cells and live heap is below
  `feat` on all 6 cells and below `base` on 4 of 6). No production change; no
  further pass. The DEV-PLAN row is benchmarked **yes**, optimized **yes (checked, no further
  pass)**.

## Hygiene and window

| Scenario | rows (base/feat/cur) | other ms/s (min-max) | strata ms/s (min-max) | quiet present | fit-llm active | qwen4 active | CONTENDED rows (base/feat/cur) | CONTENDED_lost rows (base/feat/cur) | errors |
|---|---|---:|---:|---:|---:|---:|---|---|---:|
| SOCKS5 bulk, work stealing (Gbit/s) | 5/5/5 | 0.0-168.2 | 0.0-13993.8 | 15/15 | 0/15 | 15/15 | 0/1/2 | 0/0/0 | 0 |
| SOCKS5 bulk, event loops (Gbit/s) | 5/5/5 | 0.0-269.5 | 0.0-4.0 | 15/15 | 0/15 | 15/15 | 1/0/1 | 0/0/0 | 0 |
| SOCKS5 bulk, io_uring (Gbit/s) | 5/5/5 | 3.9-706.1 | 0.0-3.9 | 15/15 | 0/15 | 15/15 | 3/0/0 | 0/0/0 | 0 |
| SOCKS5 64 B echo, work stealing (rt/s) | 5/5/5 | 4.0-35.8 | 0.0-4.0 | 15/15 | 0/15 | 15/15 | 0/0/0 | 0/0/0 | 0 |
| SOCKS5 64 B echo, event loops (rt/s) | 5/5/5 | 4.0-39.8 | 0.0-0.0 | 15/15 | 0/15 | 15/15 | 0/0/0 | 0/0/0 | 0 |
| SOCKS5 64 B echo, io_uring (rt/s) | 5/5/5 | 4.0-27.9 | 0.0-0.0 | 15/15 | 0/15 | 15/15 | 0/0/0 | 0/0/0 | 0 |
| HTTP CONNECT bulk, work stealing (Gbit/s) | 5/5/5 | 0.0-22.9 | 0.0-3.9 | 15/15 | 0/15 | 15/15 | 0/0/0 | 0/0/0 | 0 |
| HTTP CONNECT bulk, event loops (Gbit/s) | 5/5/5 | 0.0-27.8 | 0.0-0.0 | 15/15 | 0/15 | 15/15 | 0/0/0 | 0/0/0 | 0 |
| HTTP CONNECT bulk, io_uring (Gbit/s) | 5/5/5 | 0.0-35.7 | 0.0-4.0 | 15/15 | 0/15 | 15/15 | 0/0/0 | 0/0/0 | 0 |
| HTTP CONNECT 64 B echo, work stealing (rt/s) | 5/5/5 | 4.0-31.8 | 0.0-4.0 | 15/15 | 0/15 | 15/15 | 0/0/0 | 0/0/0 | 0 |
| HTTP CONNECT 64 B echo, event loops (rt/s) | 5/5/5 | 0.0-43.8 | 0.0-4.0 | 15/15 | 0/15 | 15/15 | 0/0/0 | 0/0/0 | 0 |
| HTTP CONNECT 64 B echo, io_uring (rt/s) | 5/5/5 | 0.0-27.8 | 0.0-4.0 | 15/15 | 0/15 | 15/15 | 0/0/0 | 0/0/0 | 0 |
| SOCKS5 memory, work stealing (2,000 tunnels) | 5/5/5 | 0.0-68.2 | 0.0-0.0 | 15/15 | 0/15 | 15/15 | 0/1/0 | 0/0/0 | 0 |
| SOCKS5 memory, event loops (2,000 tunnels) | 5/5/5 | 0.0-35.3 | 0.0-11.6 | 15/15 | 0/15 | 15/15 | 0/0/0 | 0/0/0 | 0 |
| SOCKS5 memory, io_uring (2,000 tunnels) | 5/5/5 | 0.0-179.2 | -44684.0-0.0 | 15/15 | 0/15 | 15/15 | 1/0/0 | 0/0/0 | 0 |
| HTTP CONNECT memory, work stealing (2,000 tunnels) | 5/5/5 | 0.0-147.6 | -41010.2-39017.3 | 15/15 | 0/15 | 15/15 | 1/1/1 | 0/0/0 | 0 |
| HTTP CONNECT memory, event loops (2,000 tunnels) | 5/5/5 | 0.0-46.5 | 0.0-11.1 | 15/15 | 0/15 | 15/15 | 0/0/0 | 0/0/0 | 0 |
| HTTP CONNECT memory, io_uring (2,000 tunnels) | 5/5/5 | 0.0-70.3 | 0.0-0.0 | 15/15 | 0/15 | 15/15 | 1/0/0 | 0/0/0 | 0 |
| SOCKS5 early+half-close, work stealing (tunnels/s) | -/5/5 | 0.0-219.8 | 0.0-0.0 | 10/10 | 0/10 | 10/10 | -/2/3 | -/0/0 | 0 |
| SOCKS5 early+half-close, event loops (tunnels/s) | -/5/5 | 0.0-106.4 | -379157.9-0.0 | 10/10 | 0/10 | 10/10 | -/2/1 | -/0/0 | 0 |
| SOCKS5 early+half-close, io_uring (tunnels/s) | -/5/5 | 0.0-238.1 | 0.0-363838.4 | 10/10 | 0/10 | 10/10 | -/2/1 | -/0/0 | 0 |
| HTTP CONNECT early+half-close, work stealing (tunnels/s) | -/5/5 | 0.0-229.9 | 0.0-455949.4 | 10/10 | 0/10 | 10/10 | -/2/2 | -/0/0 | 0 |
| HTTP CONNECT early+half-close, event loops (tunnels/s) | -/5/5 | 0.0-140.8 | 0.0-409318.2 | 10/10 | 0/10 | 10/10 | -/2/2 | -/0/0 | 0 |
| HTTP CONNECT early+half-close, io_uring (tunnels/s) | -/5/5 | 0.0-243.9 | -439268.3-0.0 | 10/10 | 0/10 | 10/10 | -/2/2 | -/0/0 | 0 |

- 330/330 rows, all 5 rounds for every `(scenario, tree)`; 0 failed/zero-rate rows, 0 retries,
  0 errors; 293 clean rows, 37 CONTENDED rows (8 in `bulk`/`echo`, 6 in `mem`, 23 in the short
  ~60-90 ms `halfclose` rows where even a single 10 ms host tick exceeds 50 ms/s, plus periodic
  `strata` helper restarts), 0 CONTENDED_lost; clean `n` per cell is 2-5 across all 66 cells
  (no cell below 2, no rerun needed).
- Every row had `quiet.state` present before and after and `fit-llm` inactive before and after;
  `qwen4` was active throughout (330/330). Load1 was 0.08-3.59 (benchmark's own load included).
  Across the 293 clean rows, `other` was 0.0-48.4 ms/s and non-negative `strata` was 0.0-11.6
  ms/s (one clean row, `r=3 feat socks-mem-uring`, had `strata = -44,684.0 ms/s` with `other =
  24.8 ms/s` when a `strata` process exited during the row).
- Host state:
  - `raw/before.txt` (16:41:15 local): AMD Ryzen 7 7800X3D (16 threads), Linux 7.0.0-44-generic,
    `rustc 1.100.0 (0ef1bc386 2026-11-09)`, df 48G avail (90%), load 0.00, `fit-llm` active,
    `qwen4` active, `quiet.state` absent, no Docker containers, `/root/bench.lock` present.
  - `raw/after.txt` (16:50:53 local): df 48G avail, load 2.16, `fit-llm` activating (just
    restarted by `quiet.sh`), `qwen4` active, `quiet.state` absent, conntrack 142,429.
  - `raw/host-after-clean.txt` (16:51:30 local): `/root/t47` absent, `quiet.state` absent,
    `fit-llm`/`qwen4`/`gnome-remote-desktop` active, no Docker containers, no `/server`, no
    benchmark processes, df 49G avail (89%), load 1.21, conntrack 121,273. `quiet.sh`'s
    pre-existing `fitconf-control-plane` container start error in `raw/run.log` is not ours.

## Not measured

Upstream-first half-close; `ProxyConfig::half_close = false`; early data exceeding `HIGH_WATER`
(client cut-off); SOCKS `BIND` and UDP associate; HTTP/2 and HTTP/3 `CONNECT`; `akio-turn`'s
TCP relay `close_after_send` (RFC 6062); `akio-http` client tunnels (`RState::Tunnel`);
`sockmap` splicing; TLS; non-loopback networks / large BDP links; other thread counts or CPUs;
any production change. The 37 CONTENDED rows remain in `raw/rows.tsv` and are excluded from the
medians and ratios.

## Reproduce

```sh
bench/results/socks-halfclose-2026-12-17/tools/run.sh 5
bench/results/socks-halfclose-2026-12-17/tools/run.sh fetch
bench/results/socks-halfclose-2026-12-17/tools/run.sh clean
```

Local: `cargo build --release -p akio-socks --example socks-halfclose-bench --example socks-halfclose-mem`.

## Files

- `tools/run.sh`, `on-host-build.sh`, `row.sh`, `driver.sh`, `window.sh`, `go.sh`, `medians.py`:
  the runner and analysis scripts (medians exclude CONTENDED and CONTENDED_lost and print clean
  `n` per cell).
- `raw/rows.tsv`: 330 rows (293 clean, 37 CONTENDED, 0 CONTENDED_lost); `raw/failed.txt` absent
  (0 failed); `raw/` also contains the 330 per-row `load-*.log` files, `ALLDONE`, `driver.log`,
  `row.log`, `run.log`, `env.txt`, `before.txt`, `after.txt`, and `host-after-clean.txt`.
- `raw/summary.md`: the tables above.
- `README.md`: the method (the measured results and decision are this report).
