# M13-T23: PGO trained on a mix of HttpArena profiles

2026-12-08, the benchmark host (Ryzen 7 7800X3D, Linux 7.0.0-44), under `quiet.sh run`. The A/B
started only after the host had gone quiet: no `cargo test` process and load average below 1.5 for
two minutes. `raw/ab/*.host` shows one other busy process in the whole run, a `python3` at one CPU
after async pgo-base round 2, and that run matches its other rounds. akio `467f9a15`, the HttpArena
`akio-evloop` entry (event loops, epoll, mimalloc, fat LTO, `target-cpu=native`).

M13-T19 trained PGO on `baseline` and measured it on `baseline` alone (+4.7%), which is an upper
bound. This measures what a profile trained on several workloads gives, and what the `baseline`
profile does to the others.

## Builds ([tools/t23.sh](tools/t23.sh))

Built in a `rust:1.99-bookworm` container, run from `debian:bookworm-slim`.

- **plain**: the entry as it is.
- **pgo-base**: PGO trained on `baseline` alone for 20 s, as in M13-T19.
- **pgo-mix**: PGO trained on 17 profiles, 10 s each: `baseline`, `pipelined`, `limited-conn`, `async`,
  `json-comp`, `json-tls`, `static-tls`, `baseline-h2`, `static-h2`, `baseline-h2c`, `json-h2c`,
  `baseline-h3`, `static-h3`, `unary-grpc`, `unary-grpc-tls`, `echo-ws`, `echo-ws-pipeline`. Counts
  are merged as they are, so busy profiles weigh most.
- **pgo-mixeq**: the same profiles, each weighted so that its hottest function counts about as much
  as the busiest profile's ([tools/merge.sh](tools/merge.sh)). The weights came out between 1 and 19
  (`raw/train/merge.log`).

Training ran the instrumented build under HttpArena's own `benchmark.sh`
([tools/train.sh](tools/train.sh)), so every profile ran with its own load generator, connections,
mounts and certificates.
- **Mounting the profile directory:** a `docker` shim ([tools/shim/docker](tools/shim/docker)) on
  the training's `PATH` mounts it into that one image's container.
- **Keeping the counts:** HttpArena ends a run with `docker stop`, and the entry is built with
  `panic = "abort"`, so no exit handler runs. The training build therefore writes its profile every
  second, to two files in turn ([tools/writer.rs](tools/writer.rs), added to the training build's
  `main` only), so a write cut by the stop leaves the other whole.
- **Merging:** for each process, the newest whole file was kept. Every profile produced one, 1–3
  processes each (one per connection count). Only `main` mismatched the profile in the PGO builds.

Binary sizes: plain 6.13 MB, pgo-base 5.27 MB, pgo-mix 5.76 MB, pgo-mixeq 5.69 MB.

## Results ([tools/ab.sh](tools/ab.sh); [raw/table.txt](raw/table.txt))

Same run, three rounds, 10 s per run, HttpArena's connection counts for each profile. In each round,
a profile runs all four builds back to back, in an order rotated by round and profile. The table
gives the median req/s over the rounds; for most rows, a build's three rounds are within 1% of each
other.

| profile | conns | plain | pgo-base | pgo-mix | pgo-mixeq | base/plain | mix/plain | mixeq/plain |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline | 4096 | 1.070M | 1.114M | 1.108M | 1.107M | 1.041 | 1.035 | 1.035 |
| pipelined | 4096 | 8.41M | 9.15M | 9.24M | 9.16M | 1.088 | **1.099** | 1.090 |
| limited-conn | 4096 | 812K | 811K | 811K | 812K | 0.999 | 0.999 | 1.000 |
| async | 32000 | 625K | 621K | 630K | 623K | 0.994 | 1.008 | 0.997 |
| json-comp | 4096 | 327K | **302K** | 336K | 338K | **0.922** | 1.027 | 1.034 |
| json-comp | 16384 | 313K | **291K** | 318K | 320K | **0.930** | 1.017 | 1.022 |
| json-tls | 4096 | 439K | 440K | 442K | 442K | 1.001 | 1.005 | 1.006 |
| static-tls | 1024 | 325K | 325K | 324K | 324K | 1.000 | 0.999 | 0.999 |
| baseline-h2 | 256 | 6.63M | 6.62M | 6.68M | 6.71M | 0.997 | 1.007 | 1.011 |
| baseline-h2 | 1024 | 6.46M | 6.44M | 6.50M | 6.49M | 0.996 | 1.006 | 1.003 |
| baseline-h2c | 256 | 6.98M | 6.95M | 7.03M | 7.03M | 0.996 | 1.007 | 1.008 |
| baseline-h2c | 1024 | 6.88M | 6.87M | 6.92M | 6.92M | 0.999 | 1.005 | 1.005 |
| baseline-h2c | 4096 | 6.29M | 6.30M | 6.34M | 6.33M | 1.001 | 1.007 | 1.006 |
| json-h2c | 1024 | 1.96M | **1.60M** | 2.26M | 2.27M | **0.816** | **1.150** | **1.156** |
| json-h2c | 4096 | 1.92M | **1.57M** | 2.20M | 2.19M | **0.821** | **1.150** | **1.142** |
| baseline-h3 | 64 | 1.94M | 1.93M | 1.95M | 1.92M | 0.993 | 1.002 | 0.988 |
| unary-grpc | 256 | 3.21M | 3.22M | 3.23M | 3.24M | 1.003 | 1.006 | 1.008 |
| unary-grpc | 1024 | 3.12M | 3.13M | 3.14M | 3.14M | 1.002 | 1.005 | 1.005 |
| echo-ws | 512 | 1.22M | 1.21M | 1.23M | 1.23M | 0.995 | 1.011 | 1.013 |
| echo-ws | 4096 | 1.19M | 1.19M | 1.21M | 1.21M | 1.000 | 1.015 | 1.015 |
| echo-ws | 16384 | 992K | 995K | 1.004M | 1.005M | 1.004 | 1.012 | 1.013 |
| **geometric mean** | | | | | | **0.979** | **1.026** | **1.026** |

## What this says

- **A profile trained on `baseline` alone is a trap.** It gains on `baseline` (+4.1%, consistent
  with M13-T19's +4.7%) and on `pipelined` (+8.8%), but loses 7–8% on `json-comp` and 18% on
  `json-h2c`. Code `baseline` never runs, here JSON serialization and compression, is laid out and
  optimized as cold. Over all 21 rows it is a 2.1% loss.
- **The mixed profile keeps the gains and drops the losses.** `baseline` +3.5% (most of
  pgo-base's +4.1%), `pipelined` +9.9%, `json-h2c` +15%, `json-comp` +2–3%, h2/h2c, gRPC and
  WebSocket +0.5–1.5%. The TLS profiles, `limited-conn` and `baseline-h3` stay level: their time is
  in crypto, connection setup and QUIC, code the build already optimizes well without a profile.
  Geometric mean: +2.6% against plain, +4.9% against pgo-base. No row loses more than 0.1%.
- **Weighting the profiles equally changes nothing** (1.026 both, rows within ±1% of each other).
  The raw merge is enough, and simpler.
- **Where the gains are:** request paths that are short and run millions of times a second
  (`pipelined`, h2c, the JSON encoder behind `json-h2c`). Profiles bound by the kernel, crypto or the
  network gain nothing, and lose nothing either.
- **What this did not measure:**
  - **Every measured profile was also trained:** these are in-sample numbers. `latency-*`,
    `connections-1m*` and `8gbit` were neither trained nor measured.
  - **An application with other handlers** would need its own profile; this one is HttpArena's
    handlers.
  - **The io_uring event loops** were not measured.
- **For the entry:** a PGO build trained on this mix is a 2–15% gain on the profiles that move, with
  no measured loss. Shipping it means adding the training to the entry's build: two builds, plus a
  training run under load, which HttpArena's single `docker build` does not have. One way is a
  profile checked in next to the entry and refreshed when akio changes. That is a decision about
  the entry, not the library.
