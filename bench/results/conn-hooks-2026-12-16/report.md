# Connection handles, close deadlines, accept and close hooks (M15-T40)

Measured 2026-12-16 on the benchmark host (gpu51) in one quiet window, 03:22:02-03:48:55Z
(11:22:02-11:48:55 local): AMD Ryzen 7 7800X3D (8 cores / 16 threads), Linux 7.0.0-44-generic,
16 CPUs. akio `265e0aad4` (team/TM1/M15-T40, rebased on main `282153265` = T39's merge
`1244c7a3f2`; the crate code is main's, the branch differs in this harness and its docs);
base `f1f7aa619` (the tree before A232), feat `7fc1db893` (A232). The first window
(02:49:51-03:11:38Z) filled the host's conntrack table and its timed rows are invalid; it is
kept in [attempt1-conntrack-full](attempt1-conntrack-full/conntrack.txt) and not used here.
The window's raw data is in [raw/](raw/); the summary tables are `raw/summary.md`.

## What is compared

The DEV-PLAN row (section 4): **Connection handles, close deadlines, accept and close hooks**
(akio-core, akio, akio-http, ADR-180, akit A232). The feature is in main: A232 is commit
`7fc1db893` (2026-11-26), its parent `f1f7aa619`; later changes touch the same crates, so the
A/B is base (before A232) against feat (A232), with cur = the branch tree; none is called main.

- **conn-plain-bench** (`bench/results/conn-hooks-2026-12-16/tools/conn-plain-bench.rs`, copied
  into all three trees unchanged): no A232 API, so the no-hooks A/B runs the same source on
  base, feat and cur.
- **conn-hook-bench** (`crates/akio-http/examples/conn-hook-bench.rs`, copied into feat, built
  on feat and cur): the same server/client code plus `hooks` (`on_accept` + `on_close`: one
  boxed handler wrapper per connection) and `deadline` (the same hooks with
  `ConnHandle::close_after(60 s)` in `on_accept`: a posted task and a wheel timer per
  connection).
- **churn-plain / http-plain**: TCP echo (each client connects, sends 64 bytes, shuts its send
  direction, reads the echo to the server's close) and HTTP/1.1 short connections (`GET
  /plaintext` with `Connection: close`, read to the server's close), plain, on base, feat and
  cur.
- **churn-hooks / http-hooks / churn-deadline / http-deadline**: on feat and cur, compared with
  the same tree's plain run of the same kind and round.
- **memory**: `mem-server` holds 100,000 idle connections from `mem-client`; server VmRSS
  before and after, per connection; plain on base/feat/cur, hooks and deadline (with
  `close_after(1 h)` per connection) on feat/cur.
- **Load**: 16 blocking client threads, 2 epoll I/O threads, 500 ms warm-up + 2 s, one process
  per (scenario, tree) per round, the tree and scenario orders rotating, CPUs 2-9, 7 rounds,
  then 3 memory rounds (7 configurations a round). `rows.tsv` has rate, CPU per connection
  (the whole machine's busy time), accepted, closed, connect-errors and the kernel's
  conntrack-full lines per run; `mem.tsv` has before/after RSS, per-connection bytes and
  conntrack-full lines.
- **The conntrack wait**: the host's `nf_conntrack` table is 2,000,500 entries with a 120 s
  TIME_WAIT; at these rates a round creates ~3M connections. `on-host.sh` waits before every
  timed run and memory measurement until 350,000 (150,000 for memory) entries are free, logs
  each wait and the count/max, and the first attempt's table-full failure is why (ADR-104's
  short-lived-connection note). No host sysctl or firewall change.
- **Accept/close evidence**: `conn-hook-bench` counts the listener's `on_accept` / `on_close`;
  the row is recorded only when `closed = accepted > 0` and `still-open = 0`.

## Results: the no-hooks A/B

Medians (min-max) of the 7 rounds; the ratio of the medians (median of one side over the median
of the other) and the median (min-max) of the 7 same-round ratios, both labelled; CPU per
connection. The plain modes have no hooks (accepted/closed 0).

| Load | base conns/s | feat conns/s | cur conns/s | feat/base ratio of medians | feat/base same-round median (min-max) | cur/base ratio of medians | cur/base same-round median (min-max) | CPU us/conn base / feat / cur |
|---|---:|---:|---:|---:|---|---:|---|---:|
| TCP churn | 76,519 (75,884-79,558) | 76,885 (76,041-79,425) | 78,229 (76,365-82,714) | **1.005** | 0.998 (0.997-1.013) | 1.022 | 1.029 (0.998-1.052) | 73.66 / 73.00 / 79.27 |
| HTTP/1.1 short | 85,819 (85,392-92,219) | 85,718 (62,639-91,402) | 89,780 (88,265-96,510) | **0.999** | 0.995 (0.734-1.001) | 1.046 | 1.046 (1.030-1.051) | 75.50 / 76.58 / 74.85 |

**The clean round** (round 5 was the one timed round the fixed rule did not mark CONTENDED:
fit-llm inactive, qwen4 active, strata 0.07%, other 37.0 ms/s): TCP churn base 79,533 / feat
79,328 / cur 82,569 conns/s → feat/base **0.997**, cur/base **1.038**; HTTP/1.1 base 91,289 /
feat 90,826 / cur 95,832 → feat/base **0.995**, cur/base **1.050**. The other six rounds were
CONTENDED (other 144.9-530.5 ms/s) and are kept in the all-round numbers; their same-round
ratios are listed in `raw/summary.md`.

The 8-byte `ConnInner` growth (the close generation) does not move the no-hooks accept rate:
the ratio of the medians is 1.005 on churn and 0.999 on HTTP, the same-round median 0.998
(0.997-1.013) and 0.995 (0.734-1.001); the clean round 0.997 and 0.995. The two estimators sit
on opposite sides of 1.000 by half a percent or less, inside the rounds' spread. cur is 2.2%
faster than base by the medians on churn (1.022; same-round 1.029, 0.998-1.052) and 4.6% on
HTTP (1.046; same-round 1.046, 1.030-1.051) from changes between A232 and cur (the current tree
is faster; not attributed to A232).

## Results: hooks and deadlines

Medians (min-max) of the 7 rounds; hooks/plain and deadline/plain are the ratio of the medians
(the ratio of the two sides' medians) and the median (min-max) of the 7 same-round ratios, each
against the same tree's plain run of that round; both columns are labelled.

| Load | tree | plain conns/s | hooks conns/s | hooks/plain ratio of medians | hooks/plain same-round median (min-max) | deadline conns/s | deadline/plain ratio of medians | deadline/plain same-round median (min-max) | CPU us/conn plain / hooks / deadline |
|---|---|---:|---:|---:|---|---:|---:|---|---:|
| TCP churn | feat | 76,885 (76,041-79,425) | 77,951 (75,662-79,564) | 1.014 | 1.003 (0.982-1.034) | 73,744 (69,823-76,774) | 0.959 | 0.963 (0.879-0.999) | 73.00 / 73.12 / 76.34 |
| TCP churn | cur | 78,229 (76,365-82,714) | 82,090 (79,447-82,852) | 1.049 | 1.023 (0.994-1.061) | 76,774 (74,905-79,325) | 0.981 | 0.968 (0.919-1.005) | 79.27 / 70.96 / 73.66 |
| HTTP/1.1 short | feat | 85,718 (62,639-91,402) | 85,751 (68,430-90,954) | 1.000 | 1.000 (0.956-1.092) | 82,827 (82,263-87,901) | 0.966 | 0.962 (0.927-1.403) | 76.58 / 75.91 / 75.88 |
| HTTP/1.1 short | cur | 89,780 (88,265-96,510) | 89,364 (37,519-95,519) | 0.995 | 0.990 (0.425-1.005) | 84,680 (83,917-90,947) | 0.943 | 0.940 (0.898-1.030) | 74.85 / 74.91 / 75.32 |

**The clean round** (round 5; single-round ratios): hooks/plain churn feat **1.003** / cur
**1.000**, HTTP feat **0.956** / cur **0.947**; deadline/plain churn feat **0.966** / cur
**0.961**, HTTP feat **0.927** / cur **0.898**.

**The hooks.** TCP churn: the ratio of the medians is 1.014 (feat) and 1.049 (cur), the
same-round median 1.003 (0.982-1.034) and 1.023 (0.994-1.061); the clean round 1.003 / 1.000.
The hook runs are not slower; the median ratios above 1 are not a claimed speedup from the
hooks (the same-round bands straddle 1.0 and the window was contended). CPU per connection
73.00 -> 73.12 (feat), 79.27 -> 70.96 (cur) us/conn. HTTP/1.1: the ratio of the medians is
1.000 (feat; 85,751/85,718 = 1.0004) and 0.995 (cur), the same-round median 1.000 (0.956-1.092)
and 0.990 (0.425-1.005); the one clean round reads 0.956 / 0.947: a ~5% dip in that round that
is not accompanied by a higher CPU per connection (76.58 -> 75.91, 74.85 -> 74.91 us/conn) and
is not repeated in round 7, where the plain rates were as high (91,402 / 96,510) and
hooks/plain read 0.995 / 0.990. With one clean round it cannot be separated from within-round
noise.

**The deadline.** The deadline costs 3.2-6.0% of the connection rate by the all-round
same-round medians (churn 0.963 / 0.968, HTTP 0.962 / 0.940) and 3.4-10.2% in the clean round
(churn 0.966 / 0.961, HTTP 0.927 / 0.898); the ratios of the medians are 0.959 / 0.981 (churn)
and 0.966 / 0.943 (HTTP), a 1.9-5.7% cost. The CPU per connection is about the same (76.34 /
73.66 churn, 75.88 / 75.32 HTTP, against 73.00 / 79.27 and 76.58 / 74.85 plain). The
per-connection deadline (a posted task and a wheel timer) is the cost.

**on_accept / on_close**: every hooks and deadline row has `closed = accepted > 0` and
`still-open = 0` (11,309,099 accepted over the hooks/deadline rows); the plain rows print 0 for
both; connect-errors 0 and conntrack-full kernel lines 0 in every timed run.

## Results: memory per connection at 100,000 idle connections

Each configuration held 100,000 idle connections (server fds grew by 100,000, accepted
100,000/100,000) and the server's VmRSS was read before and after; medians (min-max) of the 3
memory rounds. All three memory rounds were marked CONTENDED by the fixed rule (other 883.6 /
544.2 / 271.1 ms/s; fit-llm inactive, qwen4 active, strata 0.03-0.08%), and the per-round RSS
values are the same (the ranges below); the labels are kept.

| Tree | Mode | connections | VmRSS before MiB | VmRSS after MiB | per connection B | over plain B |
|---|---|---:|---:|---:|---:|---:|
| base | plain | 100,000 | 3.9 | 72.9 | 723 (723-723) | -- |
| feat | plain | 100,000 | 3.8 | 74.3 | 739 (739-739) | -- |
| feat | hooks | 100,000 | 3.9 | 80.6 | 803 (803-803) | +64 |
| feat | deadline | 100,000 | 3.9 | 87.3 | 874 (873-874) | +135 |
| cur | plain | 100,000 | 3.9 | 92.9 | 933 (933-934) | -- |
| cur | hooks | 100,000 | 3.8 | 98.9 | 997 (997-998) | +64 |
| cur | deadline | 100,000 | 3.8 | 105.8 | 1,069 (1,069-1,069) | +136 |

The 8-byte `ConnInner` growth is +16 B per held connection from base to feat (723 -> 739; the
close generation plus the allocation's alignment). The hooks add 64 B per connection (the boxed
`HookedHandler` with its `ConnHandle` and hook `Arc`s); the deadline adds 135 B over plain (the
posted task and the wheel timer), 71 B over the hooks. cur's plain is 933 B (+194 B over feat
from changes between A232 and cur), its hooks +64 B and its deadline +136 B over plain.

## Reading the numbers

- **The no-hooks path does not move** (the row's `ConnInner` is 8 bytes larger): TCP churn
  feat/base 1.005 by the ratio of the medians (same-round 0.998, 0.997-1.013), HTTP/1.1 0.999
  (same-round 0.995, 0.734-1.001), clean round 0.997 / 0.995 — the two estimators within half a
  percent of 1.000 on either side. The 8 bytes show as +16 B per held connection at 100k.
- **cur** is faster than base on the same loads (ratio of the medians 1.022 churn / 1.046 HTTP;
  same-round 1.029 / 1.046; clean 1.038 / 1.050) and 194 B per connection larger idle; both from
  changes between A232 and cur, not A232.
- **Hooks**: TCP churn no cost — ratios of the medians 1.014 / 1.049, same-round 1.003 / 1.023,
  clean 1.003 / 1.000 (the hook runs are not slower); HTTP ratios of the medians 1.000 / 0.995
  (same-round 1.000 / 0.990), the one clean round 0.956 / 0.947, not accompanied by a
  CPU-per-connection increase and not repeated at the same plain rates (round 7: 0.995 / 0.990).
  Memory +64 B per connection.
- **Deadline**: costs 3.2-6.0% of the connection rate by the all-round same-round medians
  (ratios of the medians 0.959 / 0.981 churn and 0.966 / 0.943 HTTP, a 1.9-5.7% cost; clean
  3.4-10.2%), about +71 B per connection over the hooks. The posted task and wheel timer per
  connection are the cost.
- **Optimized: checked, no further pass — no production change.** The no-hooks rate does not
  move measurably (ratios of the medians 1.005 / 0.999; same-round 0.998 / 0.995; clean 0.997 /
  0.995); the hooks show no cost on TCP churn (medians 1.014 / 1.049; same-round 1.003 / 1.023)
  and are not separable from the noise on HTTP (medians 1.000 / 0.995; same-round 1.000 /
  0.990; clean 0.956 / 0.947); the deadline's 3.2-6.0% (same-round; medians 0.959 / 0.981 and
  0.966 / 0.943) is the per-connection timer's price and no cheaper form was measured; nothing
  here is a measured win to land.

## Window hygiene

- **Timed window** (03:22:02-03:48:55Z, commit `265e0aad4`): `fit-llm` inactive every round;
  `qwen4` active rounds 1-5 and 7, inactive round 6; `strata*` 0.04-0.07% of a core rounds 1-5,
  -17.06% round 6 (the process set changed), 7.84% round 7; other processes 37.0-530.5 ms/s;
  **rounds 1, 2, 3, 4, 6 and 7 CONTENDED (other > 50 ms/s), round 5 clean** (other 37.0 ms/s).
  Load 0.83-6.67 (1-minute); 7 rounds, 149.2-263.2 s each (the conntrack waits stretch them);
  max run duration 2,561-2,574 ms; 14 rows a round.
- **Memory window** (after the timed rounds, same quiet window): all 3 rounds CONTENDED (other
  883.6 / 544.2 / 271.1 ms/s; fit-llm inactive, qwen4 active, strata 0.03-0.08%); load
  0.83-2.22; 34.7-36.5 s a round; max measurement 2.9-3.9 s.
- **Conntrack**: max 2,000,500, TIME_WAIT 120 s; the waits before the runs are logged (count at
  the wait 1,651,089-1,842,608 of 2,000,500 for the timed runs); conntrack count 56 before the
  window, 1,345,735 in `raw/after.txt` immediately after it (then draining: 319,157 a few
  minutes later); **0**
  `nf_conntrack: table full` lines in the kernel journal for 11:21:50-11:49:30 local, 0 in the
  timed rows and 0 in the memory rows; connect-errors 0 in all 98 timed rows. The first
  attempt's 17 stalled rows (1,003 full-table lines) did not recur.
- **Host**: the external qwen4 campaign's helpers were active during the window (e.g.
  `strata-host` ~8.8% and `truncate-delete` ~6.4% of a core); that is why the rounds are
  CONTENDED by the fixed rule and it was not stopped or touched. `quiet.sh` stopped and restored
  `gnome-remote-desktop.service` and `fit-llm.service`; fit-llm is active after the window. Its
  restore again tried to start the baseline container `fitconf-control-plane`, which does not
  exist ("No such container") — the baseline file lists it but it was not running at stop; the
  same pre-existing error as in the first attempt. The window's `window.log` has one harmless
  `grep: mem-server-feat-deadline-1.log: No such file or directory` from the readiness check
  racing the log's creation; the retry found the server and the row was measured (mem.tsv has
  all three feat deadline rounds).
- **Disk**: 48G free before the window (49G before the first attempt; `/root/t40` kept for the
  rerun), 49G in `raw/after.txt` before cleaning, and 49G after `run.sh clean` (458G total,
  386G used, 49G available; `/root/t40` removed; the host's baseline).

## Not measured

Other backends (io_uring) and scheduling modes (event loops, work stealing); other client
counts, I/O thread counts and payload sizes; TLS, HTTP/2 and HTTP/3 accept/close hooks and
HTTP/2 streams; UDP listeners' `on_accept`/`on_close` and `serve_datagrams`; deadlines that
fire during the traffic, cancelled or replaced deadlines and other deadline lengths; the
hooks' own CPU split from the server's or the client's (CPU is the whole machine's); a real
network; macOS and other platforms; loopback without conntrack (the benchmark runs with the
host's tracking on and waits for room in its table; NOTRACK or other conntrack timeouts are not
measured); repeated churn with TIME_WAIT deliberately full; a memory measurement's RSS under a
clean (uncontended) round — all three memory rounds were CONTENDED; and any production change
(this row measures A232 as it is).

## Raw

`raw/rows.tsv`: scenario, tree, round, rate, CPU us/conn, accepted, closed, connect-errors,
conntrack-full lines (98 rows); `raw/mem.tsv`: tree, mode, round, 100,000 connections, RSS
before/after KiB, per-connection bytes, conntrack-full lines (21 rows); `raw/run.log`: the
window and round records (waits, counts, contention marks, run durations); `raw/*.log`: each
harness process; `raw/before.txt`, `raw/after.txt`, `raw/env.txt`; `raw/window.log`;
`raw/summary.md`. The invalid first window is in
[attempt1-conntrack-full/](attempt1-conntrack-full/conntrack.txt).
