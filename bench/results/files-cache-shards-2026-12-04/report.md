# ADR-236: the static file cache in shards, measured

2026-12-04, gpu51 (Ryzen 7 7800X3D, 8 cores / 16 threads, 61 GiB), over loopback, under
`quiet.sh run`. Measured as fit's I229 (fit `bench/results/static-lookup-shards-2026-11-21`).

- Server on CPUs 0-3,8-11: `crates/akio-http/examples/files-bench.rs`, 8 event loops on epoll,
  `Files` at `/` with its defaults: `max_cache_bytes` 64 MiB, `max_cached_bytes` 256 KiB, so the
  new build has 32 shards of 2 MiB.
- wrk 4.2.0 (`wrk:local`, 8 threads) on CPUs 4-7,12-15.
- Builds: old is akio `788dd4de` (the commit before ADR-236), new is `78d9e2fc` (ADR-236).
- nginx 1.31.4 (docker, host network, 8 workers, `sendfile on`, `open_file_cache max=16384`), the
  same `nginx.conf` as fit's I229.
- Each run starts a fresh server: 5 s warm-up, 20 s measured. Three rounds alternate old / new /
  nginx.

Files: 2,099,200 random files of 8 KiB (2560 directories of 820, 17 GiB) on a tmpfs of their own,
plus `hot.bin`.

- `rand-N`: N connections, each wrk thread drawing files at random with its own seed
  (`rand.lua`).
- `hot-N`: N connections all asking for `hot.bin`.
- `old8` / `new8`: the same builds with `max_cached_bytes` 1 MiB, akit's static handler defaults
  (8 shards of 8 MiB).

Server CPU is the busy share of the server's 8 CPUs from `/proc/stat`. Scripts are in `tools/`
(`run.sh`, `gen.go`, `rand.lua`, `nginx.conf`, `build.sh`). Every run is in `raw/summary.txt` and
`raw/*.wrk`. Profiles are in `raw/*.flat.txt` and `raw/*.top` (`perf record -g`, 10 s of a
rand-512 run).

## Throughput (median of three rounds)

| Scenario | Old QPS | New QPS | New/old | nginx QPS | New/nginx (old/nginx) |
| --- | ---: | ---: | ---: | ---: | ---: |
| rand-256 | 2,069 | 245,509 | **118.7x** | 333,220 | 73.7% (0.6%) |
| rand-512 | 2,076 | 248,357 | **119.7x** | 332,102 | 74.8% (0.6%) |
| rand-512, akit's defaults (8 shards) | 2,054 | 248,531 | **121.0x** | – | 74.8% |
| hot-256 | 616,390 | 614,924 | −0.2% (spread of rounds) | 486,061 | 126.5% (126.8%) |

Rounds agree within 1.1%. No socket errors or non-2xx responses in any run.

At rand-512:

| | Server CPU of 8 | CPU per request | p50 | p90 | p99 | Peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Old | 1.08 | 520 µs | 244 ms | 310 ms | 323 ms | 86 MB |
| New | 7.92 | 31.9 µs | 1.78 ms | 3.82 ms | 6.74 ms | 96 MB |
| nginx | 7.93 | 23.9 µs | 1.49 ms | 1.74 ms | 1.95 ms | 291 MB (all workers) |

## Why the old build fell to 2k

The old build kept one CPU busy. In its profile:

- 88% is `Path` equality: `Components::next_back`, `parse_next_component_back`, `eq_by` and
  `PathBuf::eq`.
- `Rings::remove` searched the memory ring linearly, under the cache's one `Mutex<Rings>`, for
  the path and for every entry evicted.
- At 64 MiB of 8 KiB files that ring holds about 8,000 entries. Each comparison parses both paths
  component by component from the end.
- So every miss cost about 0.5 ms of that one lock, and the disk pool's 16 threads queued behind
  it.

fit's old build held its one lock about 1 µs per fill and reached 113k under the same load
(I229). akio's old build was far worse than fit's, as ADR-236 said.

In the new build's profile, locks are about 0.3% in all (futex, `Mutex::lock_contended`,
spinlocks). The time goes to the kernel: `statx`, path walks, `read` and copies. That is the same
gap fit's I229 found against nginx: an open, stat, read and close for every miss against nginx's
`sendfile` from a cached descriptor. The disk pool's waits on the shard locks were not timed
directly: akio has no lock statistics like fit's `fit_lockstat`. The profile is the evidence.

The hot file is served from the cache on the I/O thread and does not reach a shard lock. It is
unchanged, 1.27x nginx.

For reference only, since it is not the same run: fit's I229 reached 220k at rand-512 (67.6% of
nginx) on this host on 2026-11-21. akio's new build reaches 248k (74.8%) here.

## io_uring (same day, a separate run)

Same builds, files, CPUs and method, with the server on io_uring: `files-bench ... uring`,
`BACKEND=uring tools/run.sh`. The 8-shard variant ran on epoll only, since it was level with 32
shards there. nginx ran again in this run. Every run is in `uring/summary.txt` and
`uring/*.wrk`; the profiles are in `uring/*.flat.txt` and `uring/*.top`.

| Scenario | Old QPS | New QPS | New/old | nginx QPS | New/nginx (old/nginx) |
| --- | ---: | ---: | ---: | ---: | ---: |
| rand-256 | 2,083 | 246,556 | **118.4x** | 332,761 | 74.1% (0.6%) |
| rand-512 | 2,065 | 249,689 | **120.9x** | 331,317 | 75.4% (0.6%) |
| hot-256 | 666,045 | 665,181 | −0.1% (spread of rounds) | 484,478 | 137.3% (137.5%) |

Rounds agree within 1.3%. No socket errors or non-2xx responses.

At rand-512:

- **CPU per request:** old 523 µs, new 31.8 µs, nginx 23.9 µs.
- **Latency:** p50 / p99 old 244.9 / 325.7 ms, new 1.79 / 6.51 ms, nginx 1.51 / 2.03 ms.
- **Peak RSS:** new 105 MB, against 96 MB on epoll.

The old build's profile matches the epoll run: 88% `Path` comparison in the linear ring search.
In the new build's profile, no lock symbol is among the top 30.

Against the epoll run of the same day:

- **Random files:** level (249,689 against 248,357 at rand-512, +0.5%). The bound there is the
  disk pool's open, stat, read and close, the same on both backends.
- **The hot file:** 8.2% faster on io_uring (665k against 615k), p99 479 against 791 µs. The hot
  file is served from the cache on the I/O thread, where the backend matters.
