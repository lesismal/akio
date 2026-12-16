# Tracker store: a bound of all peers, settings in place, hooks, fib's answers (M15-T36)

Measured 2026-12-16 on the benchmark host (gpu51) in one quiet window (host clock
08:25:12-08:26:40; UTC 00:25:12-00:26:40): AMD Ryzen 7 7800X3D (8 cores / 16 threads), Linux
7.0.0-44-generic, 16 CPUs. akio tree at `46d9c0fc` (team/TM1/M15-T36; base `9c23cf2f` = the
T33 merge).

## What is compared

The DEV-PLAN row (section 4): **tracker store: a bound of all peers, settings in place,
hooks, fib's answers** (ADR-196, akit A285). The code is already on main: A285 is commit
`d6240cd62` (2026-11-29), and the tracker code has not changed since (`git log
d6240cd62..main -- crates/akio-bittorrent/src/tracker.rs` is empty). So the A/B is the tree
**before** A285 — **`8f165a95`** (`d6240cd62~1`, the A288 commit) — against the tree **with**
it — the branch tree. Neither side is called main.

- **Harness**: `crates/akio-bittorrent/examples/tracker-bench.rs`, the same source compiled
  into both trees, using only the API both have (`TrackerServer::new(
  TrackerConfig::default())`, `handle_udp(from, data)`, `handle_http(ip, target)`); one fresh
  server per run, the default configuration, **no hooks set**. `run.sh` extracts the base tree
  from git and `on-host-build.sh` copies the file into it (it was also built against the base
  tree locally before the window).
- **Modes** (one process per (mode, tree) per round, `ANNOUNCES=200000`, `PEERS=200`, CPUs
  2-9, the tree order alternating by round, 7 rounds, one quiet window; in-process calls, no
  sockets):
  - `udp`: 200 leecher peers (`left=1`) re-announcing over UDP, `num_want` 50, no event;
  - `udp-churn`: each announce a new peer, the next a `stopped` for it — one new and one
    leaving peer alternate (the `max_total_peers` atomic);
  - `http-compact`: `compact=1`, `numwant=50`, `left=1`;
  - `http-noncompact`: `compact=0`, `numwant=50`, `left=1` (the non-compact answer the old
    tree gave by default);
  - `http-default`: the bare announce (no `compact`, `numwant`, `left`) — the **fib's
    answers** of A285 (compact by default, a missing `left` a leecher);
  - `http-churn`: the compact announce with new and `stopped` peers alternating.
- **Variants on the new tree only** (the old tree has none of them),
  `crates/akio-bittorrent/examples/tracker-store-bench.rs`, baseline against the variant in
  one process, same requests, the steady compact HTTP announce (200 peers, warm-up pass):
  - `hooks`: `allow_fn` and `authorize` set (trivial counting closures) against none;
  - `bound`: `max_peers_per_swarm` 100000 on both, `max_total_peers` 100 against the default
    500000 — after 100 peers new ones still get peers but are not recorded;
  - `settings`: another thread calls `set_config` every ~200 µs, swapping two configurations,
    while the announces run, against no swaps.
- **Metric**: medians and min-max of the 7 rounds; the ratio of the medians (new / base) and
  the median (min-max) of the 7 same-round ratios; answer bytes per announce.

## Results: announces per second

| Mode | base announces/s | new announces/s | medians new/base | same-round new/base | answer bytes base -> new |
|---|---:|---:|---:|---:|---:|
| udp | 1,057,348 (1,037,628-1,071,370) | 1,025,072 (1,010,890-1,032,762) | **0.969** | 0.967 (0.952-0.988) | 320 -> 320 |
| udp-churn | 2,799,882 (1,993,897-2,818,097) | 2,648,510 (2,599,215-2,721,518) | **0.946** | 0.965 (0.939-1.316) | 20 -> 20 |
| http-compact | 708,890 (704,106-718,807) | 649,785 (646,830-651,539) | **0.917** | 0.917 (0.903-0.923) | 360 -> 380 |
| http-noncompact | 68,842 (66,734-69,421) | 69,398 (68,370-70,024) | **1.008** | 1.009 (0.987-1.041) | 1,508 -> 1,528 |
| http-default | 1,057,179 (1,044,985-1,067,776) | 681,303 (659,217-689,956) | **0.644** | 0.643 (0.624-0.660) | 58 -> 380 |
| http-churn | 1,220,771 (1,201,703-1,236,019) | 1,020,378 (1,017,242-1,025,631) | **0.836** | 0.837 (0.828-0.849) | 56 -> 76 |

## Results: new-tree variants (baseline against variant, one process)

| Variant | baseline announces/s | variant announces/s | medians variant/baseline | same-round ratio | evidence (median) |
|---|---:|---:|---:|---:|---|
| hooks | 631,664 | 586,752 | **0.929** | 0.924 (0.917-0.943) | 400,400 hook calls = 2 × 200,000 + 400 (one `allow_fn` + one `authorize` per announce, plus the warm-up pass's 200 × 2) |
| bound | 634,114 | 629,127 | **0.992** | 0.992 (0.968-1.007) | `peers()` 100,000 (baseline; its `max_peers_per_swarm` 100000 caps it) vs 100 (the total bound) |
| settings | 628,518 | 628,729 | **1.000** | 0.999 (0.997-1.004) | `peers()` 200 before and 200 after the swaps in every round (the swarms kept) |

The variants run the steady compact HTTP announce; their baselines (~630,000/s) sit with the
A/B's new-tree `http-compact` (~650,000/s), which starts from an empty store (the variants'
servers were warmed up with one pass of the 200 peers first).

## Reading the numbers

- **The A/B (the row's left), no hooks set**: the tree with A285 is slower on the per-request
  path. `udp` 1,057,348 -> 1,025,072 (**-3.1%**, same-round 0.952-0.988), `udp-churn`
  2,799,882 -> 2,648,510 (**-5.4%**, 0.965; one round at 1.316), `http-compact` 708,890 ->
  649,785 (**-8.3%**, 0.903-0.923), `http-churn` 1,220,771 -> 1,020,378 (**-16.4%**,
  0.828-0.849), and `http-noncompact` 68,842 -> 69,398 (**+0.8%**, 0.987-1.041, within noise).
  That is the cost of what A285 added per request: the settings behind
  `RwLock<Arc<TrackerConfig>>` read once with an `Arc` clone (the old code read its settings
  directly), the stricter fib's-answers parser and the extra `external ip` field in HTTP
  answers (360 -> 380 bytes on the compact answer), the `max_total_peers` atomic per new or
  leaving peer, and the allow/authorize checks. The churn modes, whose answers are tiny, show
  the per-request work most directly (http-churn 0.836, udp-churn 0.946); where the answer
  building dominates (http-noncompact, 1.5 kB answers) the difference is within noise.
- **fib's answers**: the default HTTP announce (no `compact`, `numwant`, `left`) is not a
  like-for-like cost. On the old tree a missing `left` was a seeder, and every peer here
  announces without `left`, so the old answer had **no peers** (58 bytes); on the new tree a
  missing `left` is a leecher and the answer has **50 peers**, compact (380 bytes). The
  1,057,179 -> 681,303 (**0.644**) is mostly that content change: the new tree answers more.
  The like-for-like format comparison is `http-noncompact` (1.008, 1,508 -> 1,528 bytes, the
  `external ip` field).
- **Variants**: setting the hooks costs **0.929** on the compact HTTP announce (7.1%; one
  `allow_fn` and one `authorize` call per announce — 400,400 calls for 200,000 announces and
  the 400 of the warm-up); swapping the settings in place every ~200 µs costs nothing
  measurable (**1.000**) and keeps the swarms (`peers()` 200 before and after every round);
  the total bound full at 100 peers costs **0.992** (within the same-round spread 0.968-1.007;
  the baseline had recorded 100,000 peers — its `max_peers_per_swarm` cap — the variant 100).
- **Optimized**: the A/B shows **no measured win** for the tree with A285 — it pays 3-8% of
  announces/s on the like-for-like paths (and 16% on the tiny-answer churn) for the added
  contract: the settings swapped in place, the bound of all peers, the hooks, fib's answers.
  Its per-request work is the minimal one the row's left names (one `RwLock` read and `Arc`
  clone per request, one atomic per new or leaving peer); no further optimization was
  attempted, and none shows a win to adopt. The benchmark records the cost of that design.

## Not measured

- real sockets and the engine's I/O threads (the handlers are called in-process), HTTP
  parsing of real requests;
- scrapes (HTTP or UDP), malformed queries and the failure paths, connection-id expiry, IPv6
  peers;
- concurrency: one thread per server here; the `RwLock` read and `Arc` clone against a writer
  only through the settings swap thread; the `max_total_peers` atomic under many threads;
- more than 200 steady peers or 200,000 new peers; the default 500,000 bound reached (the
  bound variant used 100, and the baseline's own `max_peers_per_swarm` capped it at 100,000);
- `max_scrape`, `min_interval`, `external ip` other than the default, the `allow` list, real
  `allow_fn`/`authorize` workloads (trivial closures here), the cost of `range()`/`peers()`,
  the `peer_ttl` expiry sweeps;
- memory per peer, other CPUs, architectures or OSes.

## Window hygiene

- `fit-llm` stopped for the window and inactive at every round; `qwen4` active and its
  `strata*` processes used 0.00% (3 rounds) or 0.10% (4 rounds) of a core; every other process
  used 5.0-11.8 ms a second (the limit 50 for a CONTENDED mark) — no round marked CONTENDED.
- Load: 0.96-0.99 (1-minute; the benchmark's own processes and the tail of the builds),
  0.53-0.66 (5-minute), 0.24-0.32 (15-minute); each round ~10.1 s.
- `df -h /` 50G before and 50G after removing `/root/t36`; `/dev/shm` not used.

## Decision and the row

Benchmarked: **yes** — announces per second through `handle_udp` and `handle_http` (six
modes, base `8f165a95` against the branch tree, no hooks set), answer bytes, and the
new-tree bound/settings-in-place/hooks variants with their evidence. Optimized: **yes, no
further pass** — the per-request work A285 added is measured at 3-8% of announces/s on the
like-for-like paths (udp 0.969, udp-churn 0.946, http-compact 0.917, http-churn 0.836,
http-noncompact 1.008 within noise), the variants at 0.929 (hooks), 0.992 (bound) and 1.000
(settings); there is no measured win for a further change, and `http-default` 0.644 is the
fib's-answers content change, not a like-for-like cost. The left note records the measured
A/B and the not-measured list.

## Provenance and raw data

- Measured tree `46d9c0fc` (team/TM1/M15-T36; base `9c23cf2f`), base tree `8f165a95`
  (`d6240cd62~1`): `crates/akio-bittorrent/examples/tracker-bench.rs`,
  `examples/tracker-store-bench.rs` and this directory (`run.sh`, `on-host-build.sh`,
  `on-host.sh`, `medians.py`, README).
- `raw/`: `bench.tsv` (tree, mode, round, rate, bytes), `variants.tsv` (variant, round,
  baseline, variant, evidence), the per-run logs (`bench-<tree>-<mode>-<round>.log`,
  `variant-<v>-<round>.log`), `run.log` (window, host, commits; per round the load,
  `fit-llm`/`qwen4` states, strata CPU percent, other-process ms/s, wall ms, CONTENDED
  marks), `before.txt` / `after.txt`, `env.txt`, `window.log`, `summary.md`.
- One command from the working machine:
  `bench/results/tracker-store-2026-12-16/tools/run.sh 7`. The numbers are summarized in the
  "Tracker store" section of [docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md).
