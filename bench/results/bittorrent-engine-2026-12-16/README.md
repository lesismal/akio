# M15-T37: a BitTorrent client on the caller's engine

**Run 2026-12-16 on the benchmark host (`gpu51`, `192.168.1.3`) under `quiet.sh`; results in
[report.md](report.md).** The row (ADR-196, akit A283) had no benchmark; this directory holds the
`bt-bench` A/B of the client on a caller's engine against its own.

## What was measured

- Harness change: one env switch in `crates/akio-bittorrent/examples/bt-bench.rs`,
  `BT_BENCH_ENGINE=1` — one started engine (`Engine::builder().udp_client_threads(2).client_threads(2).build()`
  then `start()`) passed as `ClientConfig::engine` to the seeder and every leecher; the default
  run is unchanged.
- Three binaries, 7 rotating rounds, CPUs 2-9, one quiet window: `base` = `bt-bench` of
  `55a687f10^` (before the feature; the same harness file as the feature commit; not main), `own`
  = the branch's `bt-bench` with the client's own engine, `caller` = the branch's with
  `BT_BENCH_ENGINE=1`. TCP `256 5 tcp plain`, uTP `16 3 utp plain` (uTP at 256 MiB was ~13 MiB/s,
  stopped; the shorter payload is used for all three).

## Result

TCP: `base` 2,489.2, `own` 2,473.7, `caller` 2,488.5 MiB/s — caller/own **1.014** (0.962–1.033),
base/own **0.995** (0.993–1.056): the caller's engine costs nothing measurable, the default path
did not move. uTP: `base` 3.9, `own` 7.8, `caller` 5.2 MiB/s (`base` 2.9–10.4, `own` 2.6–15.3, `caller` 3.5–10.3) — caller/own 0.825
(0.340–3.0), base/own 0.757 (0.190–2.42): uTP is slow and too variable here to resolve a
difference; the uTP rows ran through the caller engine's bound socket (`UdpBinding::send_to` first
datagram, the peer's connection after; by code reading plus the rows running, no per-datagram
count). Other processes 3.4–20.2 ms/s, engine 0.0–3.4 ms/s, no row contended; load 0.10–0.96. No
production change; details in [report.md](report.md).

## Files

- `tools/run.sh`: the 7 rounds, the three binaries, the two transports, `taskset`, per-row `/proc`
  measurement.
- `raw/rows.tsv`, `raw/env.txt`, `raw/bench-output.log`, `raw/quiet.log`.

## Reproducing

```sh
W=/root/m15t37 /root/akio-bench/quiet.sh run bash -c \
    'cd /root/m15t37 && ROUNDS=7 bash tools/run.sh'
```

Launch detached (`setsid nohup … < /dev/null`) and leave the host alone while it runs.

## Not measured

Other engine configs (thread counts, a UDP listener instead of `udp_client_threads`, the engine's
own listeners/other traffic, other backends), uTP's low and variable rate and its cause, the
caller/own uTP difference (unresolved), other swarms/payloads/RC4/DHT/trackers/web seeds on the
caller's engine, a real network, the client's close/join lifecycle timing.
