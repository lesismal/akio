# M15-T29: BitTorrent peer filter, connection and dial bounds, disk queue, limits in place

**Run 2026-12-16 on the benchmark host (`gpu51`, `192.168.1.3`) under `quiet.sh`; results in
[report.md](report.md).** The DEV-PLAN row had no benchmark for the client's peer filter, its
connection and dial bounds, the disk queue bound and limits changed in place (ADR-196, akit A284);
this directory holds the same-run A/B and the evidence that the switches ran.

## What was measured

- Harness: `crates/akio-bittorrent/examples/bt-bench.rs` (same args; one seeder + one leecher in
  memory, a fresh leecher per transfer), extended by environment switches only:
  `BT_BENCH_FILTER=1` (an accept-all `PeerFilter` that counts its calls), `BT_BENCH_BOUNDS=1`
  (`max_conns=2`, `max_half_open=1`, `max_peers_per_torrent=2`), `BT_BENCH_INPLACE=1`
  (`Client::set_limits`/`set_filter` on the leecher every 10 ms while the transfer runs),
  `BT_BENCH_DISK_QUEUE=<bytes>`.
- Load: one 512 MiB torrent, 256 KiB pieces, TCP, plain (`bt-bench 512 8 tcp plain`), 8 transfers
  per row, variants base / filter / bounds / inplace / all, 7 rounds rotating the order,
  `quiet.sh`; the same binary every row.
- Metric: the bench's MiB/s (median of the 8 transfers per row), `variant/base` as the median of
  the per-round ratios; the filter call count, the `limits()` readback and the in-place change
  count are printed by the bench and recorded per row; "other" processes' CPU and the qwen/strata
  engine's CPU per row (`/proc/<pid>/stat`), contended over 50 ms/s of other.

## Result

No throughput cost: base 2,145.7 MiB/s; filter 2,137.2; bounds 2,142.8; inplace 2,130.4 (193–197
`set_limits`/`set_filter` calls per row); all 2,155.3. The all-row median ratios (0.9963 / 1.0081 /
0.9943 / 1.0014) are biased by contended rows — 15 of 35 rows had another process over 50 ms/s
(up to 896 ms/s, ~0.9 of a core), unevenly: 2/7 base, 2/7 filter, 4/7 bounds, 4/7 inplace, 3/7
all. Excluding every round in which base or the variant is contended, the median ratios are
**0.9984** (filter, n=4), **0.9901** (bounds, n=2), **0.9873** (inplace, n=2), **1.0014** (all,
n=3); bounds' all-row ratio changes sign. The per-round ratios of the uncontended pairs span
0.9702–1.0210 (−2.98% to +2.10%), the row-median ratios 0.993–1.005. The switches ran: the filter
closure was called 48–50 times per row (≈6 per transfer), the seed read back 2/1/2 limits, the
in-place thread made 24–25 changes per transfer. The cost is where the source has it — a relaxed
load per block request (disk queue), a compare-and-swap per dial, two relaxed loads per connection
attempt, one filter call per connection or dial — and it is not resolvable in throughput; "none
needed". Table, ranges and the caveats are in [report.md](report.md).

## Files

- `tools/run.sh`: the 7 rounds, the variants, the per-row `/proc` measurement.
- `raw/rows.tsv`: round, load average, variant, `limits()` readback, median MiB/s, the 8 transfer
  values, in-place changes, filter calls, other ms/s, engine ms/s, contended; `raw/env.txt`: host,
  kernel, CPUs, load, df, commit, binary hash; `raw/bench-output.log`: each row's bench output;
  `raw/quiet.log`: the window's `quiet.sh` log.

## Reproducing

```sh
# on the host: tree at $W/src, release example built into $W/t, quiet.sh at /root/akio-bench
W=/root/m15t29 /root/akio-bench/quiet.sh run bash -c \
    'cd /root/m15t29 && ROUNDS=7 ARGS="512 8 tcp plain" bash tools/run.sh'
```

Launch it detached from the ssh session (`setsid nohup … < /dev/null`, and leave the host alone
while it runs): two runs started with `(nohup … &)` from the ssh session died after some rows (the
bench had printed, no row was written, the shell said nothing, `quiet.sh` restored) until the
driver was started with `setsid`; that run finished with the `done` file. An earlier window used a
machine-wide `/proc/stat` busy figure for "other", made unusable by the per-CPU jiffy rounding
(its difference could be negative); its rows are not kept.

## Not measured

Real disk I/O and the disk queue bound filling (in-memory storage: the bound's cost is the two
relaxed loads per block request, the 64 MiB default never filled); many peers/connections at once
(one peer: the bounds are exercised and allowed, never refuse); per-dial/per-connection latency and
`refilter` with many peers; a client on the caller's engine; uTP/encryption; other disk-queue
values. The host's `/root/m15t29` was removed at close; no system package was installed.
