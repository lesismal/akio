# Connection handles, close deadlines, accept and close hooks (M15-T40)

**Status: measured 2026-12-16 on the benchmark host under `quiet.sh` in one window
(03:22:02-03:48:55Z); the numbers, the window hygiene and the decision are in
[report.md](report.md).** The first window (02:49:51-03:11:38Z) hit the host's conntrack table
and its timed rows are invalid; it is kept in
[attempt1-conntrack-full](attempt1-conntrack-full/conntrack.txt) and not used. This file is the
method and the reproduction.

## What is compared

The DEV-PLAN row (section 4): **Connection handles, close deadlines, accept and close hooks**
(akio-core, akio, akio-http, ADR-180, akit A232). Its left note: "Same-run A/B against main: TCP
accept rate (connect, one echo, close) and HTTP/1.1 short connections with no hooks (should not
move: `ConnInner` is 8 bytes larger), with `on_accept` + `on_close` (one boxed wrapper per
connection), and with `close_after` set in `on_accept` (a posted task and a wheel timer per
connection); memory per connection at 100k idle connections with a deadline each."

The feature is on main: A232 is commit `7fc1db893` (2026-11-26), its parent `f1f7aa619`. The
`akio-core`/`akio`/`akio-http` code has later changes, so "against main" here is the tree
**before** A232 against the A232 commit, with the current tree measured too:

- **base**: `f1f7aa619`, the tree before A232, extracted from git by `tools/run.sh`. It has no
  `Listener::on_accept` / `on_close` and no `ConnHandle::close_after`, so it runs the plain
  scenarios only.
- **feat**: `7fc1db893`, the A232 commit: the close generation on `ConnInner` (8 bytes), the
  `ConnHandle`, the hooked acceptor and the listener hooks.
- **cur**: the branch tree (main + this harness), to see whether later changes moved the same
  paths. None of the three is called main.

The harnesses are two sources of the same server and client code:

- `conn-plain-bench`: `tools/conn-plain-bench.rs`, copied into base, feat and cur unchanged and
  built on all three. It uses only API that existed before A232 (no `on_accept` / `on_close`, no
  `ConnHandle`), so the no-hooks A/B runs the same source on every tree.
- `conn-hook-bench`: `crates/akio-http/examples/conn-hook-bench.rs` in the branch tree, copied
  into feat and built on feat and cur only. It needs the A232 API (`on_accept` / `on_close`,
  `ConnHandle::close_after`) and adds the `hooks` and `deadline` modes to the same `plain` path.

The two share the same server, client and window code; only the hook modes differ, so the
hooks/plain and deadline/plain ratios compare the same plain path with the hooks added. Both
take the mode as their first argument (`plain`, or `hooks` / `deadline` on `conn-hook-bench`),
so one command runs either binary for the plain scenarios.

Scenarios, one process per (scenario, tree) per round, the trees alternating order by round,
alternating the six scenario blocks by round too, CPUs 2–9, one `quiet.sh` window, 2 s after an
unmeasured 500 ms warm-up. An in-process akio / akio-http server with 2 epoll I/O threads and 16
blocking std client threads over loopback:

- **churn-plain** (base, feat, cur, `conn-plain-bench`): TCP echo server; each client connects,
  sends 64 bytes, shuts its send direction and reads the echo until the server's close, over and
  over. Per-connection accept-and-close rate and the whole machine's busy CPU per connection.
  No hooks.
- **http-plain** (base, feat, cur, `conn-plain-bench`): an akio-http HTTP/1.1 server (`GET
  /plaintext` → `Hello, World!`); each client connects, sends one request with `Connection:
  close` and reads the answer until the server's close, over and over. No hooks.
- **churn-hooks / http-hooks** (feat, cur, `conn-hook-bench`): the same servers with `on_accept`
  + `on_close`: one boxed handler wrapper per connection (akio-core's `HookedHandler`). Compared
  with the same tree's `conn-plain-bench` plain run of the same kind and round.
- **churn-deadline / http-deadline** (feat, cur, `conn-hook-bench`): the hooks, with `on_accept`
  also calling `ConnHandle::close_after(60 s)` (a posted task and a wheel timer per connection).
  Compared with the same tree's plain run.
- **memory** (plain on base, feat, cur from `conn-plain-bench`; hooks and deadline on feat and
  cur from `conn-hook-bench`): `mem-server` (the TCP echo server, epoll, 2 I/O threads) holds
  100,000 idle connections from `mem-client`; the server's VmRSS before and after, per
  connection. `deadline` gives each connection `close_after(1 h)` in `on_accept` (no deadline
  fires during the hold).

The 100,000 connections (and the churn/HTTP clients, whose short-lived sockets would otherwise
sit in TIME_WAIT) bind their source addresses from `CONN_SRC_IPS` loopback addresses (256,
127.0.0.1 and up): each source address has its own ephemeral port range, so no one range is
exhausted. `run.sh` records the host's `net.ipv4.ip_local_port_range` and `tcp_tw_reuse` and the
harness prints the source-address count it used; `CONN_SRC_IPS=0` dials unbound (for a host whose
loopback has only 127.0.0.1, e.g. macOS without aliases).

**The conntrack table.** The host's loopback connections are tracked by `nf_conntrack`
(`nf_conntrack_max` 2,000,500; `nf_conntrack_tcp_timeout_time_wait` 120 s). Sixteen clients at
30-100k connections a second for 2.5 s, 14 runs a round, create about 3M connections a round;
the first attempt filled the table, the kernel logged `nf_conntrack: table full, dropping
packet`, SYNs were dropped and runs came out at 0 or a fraction of their rate while the harness
still reported 0 connect errors (connect retried through the SYN timeouts). This is the failure
ADR-104 records for short-lived benchmarks ("wait until the kernel's conntrack table has room
first ... at 200k connections a second it fills up (2M entries, 120 s each in TIME_WAIT) and
then drops SYNs"). Following it, `on-host.sh` waits before every timed run and every memory
measurement until `nf_conntrack_count` leaves `CT_NEED` (350,000) / `CT_MEM_NEED` (150,000)
entries free, logs each wait and the count/max, and records per run the harness's
`connect-errors` and the kernel's `nf_conntrack: table full` lines in that run's interval; a
timed run over `RUN_MAX_MS` (15 s), with a connect error, or with a full-table line fails the
window. No host sysctl or firewall setting is changed. The counts (rows.tsv `ctfull`, mem.tsv
`ctfull`) and the waits are in `raw/run.log`.

**Accept / close evidence.** `conn-hook-bench` counts the listener's `on_accept` and `on_close`
calls, and after the clients stop it waits up to 2 s for `closed` to catch `accepted`, printing
the number still open; `conn-plain-bench` has no hooks and prints 0 for all three. Every row
records `accepted`, `closed`, `still-open` and `connect-errors`; `on-host.sh` fails the window
if `on_close` did not equal `on_accept` or anything was still open, and the report checks that
the hooks and deadline rows have `closed = accepted > 0` while the plain rows have 0.

- **Metric**: medians and min–max of the rounds, the ratio of the medians and the median
  (min–max) of the same-round ratios; for the memory, the median (min–max) of the bytes per
  connection.

## Reproduce

One command, from the working machine to the benchmark host (192.168.1.3, `root`, key
`~/.ssh/id_ed25519_llm51`; `DIR=/root/t40`), in one `quiet.sh run` window:

```sh
bench/results/conn-hooks-2026-12-16/tools/run.sh 7                        # timed rounds + memory
bench/results/conn-hooks-2026-12-16/tools/run.sh clean                    # frees /root/t40
```

It extracts base and feat from git (`git archive`), syncs both and the worktree, builds
`conn-plain-bench` for base, feat and cur and `conn-hook-bench` for feat and cur, runs the timed
rounds and the memory measurement inside one `quiet.sh run` (with the conntrack wait before
every run), fetches `raw/rows.tsv`, `raw/mem.tsv`, the logs and `raw/run.log`, `raw/before.txt`
/ `raw/after.txt` / `raw/env.txt`, and writes the medians tables (`tools/medians.py`) to
`raw/summary.md`. Env `CT_NEED`, `CT_MEM_NEED`, `RUN_MAX_MS` set the wait and the fail limit.
Locally (akio only):
`cargo run --release -p akio-http --example conn-hook-bench -- churn deadline 2 16 epoll 2`;
for the plain harness, copy `tools/conn-plain-bench.rs` into a tree's
`crates/akio-http/examples/` and run
`cargo run --release -p akio-http --example conn-plain-bench -- churn plain 2 16 epoll 2`.

`quiet.sh` stops `fit-llm.service` and `gnome-remote-desktop` only: `qwen4.service` and its
`strata*` processes (the external LLM campaign) are not stopped. `on-host.sh` records per round
the load, the `fit-llm` and `qwen4` states, the strata processes' CPU ticks over the round
(`strata-cpu-pct`) and every other process's CPU over the round (`other-ms/s`, the harness shell
aside); a round is marked `CONTENDED` when `fit-llm` is active, or `qwen4` is active and the
strata processes used more than 2% of a core, or another process used more than 50 ms a second.
The host build is kept at `$DIR` for a rerun until `run.sh clean`; the benchmark leaves `/root`
with 50G free.

Numbers go into docs/BENCHMARKS.md and the DEV-PLAN row only from that host under `quiet.sh`
(docs/rules.md rule 17), never from a macOS or loaded host.

## Files

- `tools/run.sh`: extracts base/feat, syncs, builds on the host, runs the window, fetches the raw
  data, writes the medians.
- `tools/on-host-build.sh`: builds `conn-plain-bench` for base, feat and cur from the one
  `tools/conn-plain-bench.rs`, and `conn-hook-bench` for feat and cur from the branch's example.
- `tools/conn-plain-bench.rs`: the plain harness, copied into base, feat and cur unchanged.
- `tools/on-host.sh`: the timed rounds and the memory measurement, the per-round load/contention
  records, the `rows.tsv`/`mem.tsv` rows and the logs.
- `tools/medians.py`: the tables.
- `raw/`: the clean window's data and logs (added by the run).
- `attempt1-conntrack-full/`: the first window's data and logs, invalid (the conntrack table
  filled; see `conntrack.txt` there); not used in the report.

## What the row needs

The row said **benchmarked: no**, **optimized: no**, with the same-run A/B, the hooks, the
deadline and the 100k memory named in its left. The run measured all of them (both estimators
are labelled in the report and `raw/summary.md`: the ratio of the medians and the same-round
median): no-hooks feat/base **1.005** by the ratio of the medians on TCP churn (same-round
0.998) and **0.999** on HTTP/1.1 (same-round 0.995), clean round 0.997 / 0.995; hooks churn
1.014 (feat) / 1.049 (cur) by the medians, same-round 1.003 / 1.023, clean 1.003 / 1.000, and
HTTP 1.000 (feat; 85,751/85,718 = 1.0004) / 0.995 (cur) by the medians, same-round 1.000 /
0.990, clean 0.956 / 0.947 in the one clean round (not separable from the noise); deadline
churn 0.959 / 0.981 and HTTP 0.966 / 0.943 by the medians, same-round 0.963 / 0.968 and
0.962 / 0.940 (3.2-6.0%), clean 0.966 / 0.961 and 0.927 / 0.898; memory at 100k idle
connections 723 -> 739 B plain (+16 B, the 8-byte close generation), +64 B hooks, +135 B
deadline (feat; cur plain 933, +64 / +136). Six of the seven timed rounds and all three memory
rounds were CONTENDED by the fixed rule (the external qwen4 campaign's helpers); round 5 is the
clean round, and both the all-round and clean-round ratios are in the report. The row becomes
**benchmarked: yes, optimized: yes (checked, no further pass; the costs named, no production
change)**; the not-measured list is in [report.md](report.md) and below.

## Not measured

TLS, HTTP/2 and HTTP/3 accept/close hooks (`Context::connection` on HTTP/2 is not a separate
scenario here); UDP listeners' `on_accept`/`on_close` and `serve_datagrams`; other backends
(io_uring) and scheduling modes (event loops, work stealing); other connection counts, client
counts and I/O thread counts; deadlines that fire during the traffic, cancelled or replaced
deadlines, and other deadline lengths; the hooks' own CPU split from the server's or the
client's (CPU is the whole machine's); a real network; macOS and other platforms; loopback
without conntrack (the benchmark runs with the host's tracking on and waits for room in its
table; a NOTRACK rule or other conntrack timeouts are not measured); repeated churn with
TIME_WAIT deliberately full; HTTP/2 streams; and any production change (this row is a
measurement of A232 as it is).
