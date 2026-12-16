# M15-T44: akio-media for akit's streaming roles: RTMP start deadline and preamble, RTMP client counters and state hook, SRT push hooks, HLS of two formats, WHEP play wait

**Status: run and reported in [report.md](report.md) (2026-12-16/17 on the benchmark host
under `quiet.sh`): 217/217 rows, 0 failed/zero-rate rows, 0 retries, 46 rows CONTENDED (all in
the first 102-row part, from the external `ha-ws-run`/`gcannon` containers; kept in `raw`, labels
kept, excluded from the medians/ratios with n per cell), 0 CONTENDED_lost, 171 clean rows, clean
n 4-7 per cell, no rerun. The first part was stopped at row 102 and resumed after the host was
quiet for the remaining 115 rows. The row is benchmarked **yes**, optimized **yes (checked, no
further pass; no production change)**.** This file is the method and the reproduction.

## What is compared

The DEV-PLAN row: **akio-media for akit's streaming roles: RTMP start deadline and preamble, RTMP
client counters and state hook, SRT push hooks, HLS of two formats, WHEP play wait** (`akio-media`,
ADR-197, akit A263-A267, A295, A297, A298). Its left: "Same-run A/B against main: RTMP fan-out to
100 players (packets per second, CPU per packet; the egress now checks its preamble `Option` per
packet), an RTMP push's send rate (one relaxed `fetch_add` per message), SRT push packets per
second (one `Option` check per event), HLS playlist and segment requests per second with a prefix
and `formats` (the path is now matched against the prefix and the format looked up per request)."

The batch is eight contiguous commits, all on main. **base** = `90815d1e`, the parent of the
batch's first commit; **feat** = `d92490d83`, the batch tip; **cur** = the branch tree (main
`7eb0e71a1` + this harness). None of the three is called main.

The batch: `f363d3c40` A265 (SRT stream-ID query split), `dfea54684` A263 (RTMP message bound,
refusals, deadline to publish/play, the preamble sent once under a lock), `b49bb0daf` A297 (RTMP
client over TLS, `rtmps://`), `b3cfa6105` A298 (RTMP client state hook and counters; SRT push
hooks), `f904c6606` A266 (HTTP-FLV and HLS under a path prefix; one Hls serving both segment
formats), `a48a423fa` A267 (a WHEP offer waits for its publisher, a viewer for a republish),
`ea3516d16` A295 (MP4 probe skipping the sample tables), `d92490d83` A264 (RTSP request hook,
DESCRIBE authorized, queries kept, sessionless idle bound).

Later akio-media work on main is **cur drift, not the batch**: `59b5b1ef2` A312
(`HubConfig::on_stream_removed`), `e206fdc2e` (the ADR renumber), tests/docs, and `dffa05fb2`
(T25's `media-bench-server`, which is not at base or feat).

## Harness and the one difference

- The base-compatible harness — `crates/akio-media/examples/media_roles_common/mod.rs`,
  `media-roles-server.rs` and `media-roles-bench.rs` — uses only API that predates the batch, so
  the same source is built in base, feat and cur. The server serves RTMP, SRT, HLS, RTSP or WHEP
  (mock WebRTC engine); `stats_port` answers the hub's stream table; the load runs the fan-out,
  push, SRT push, HLS, RTSP, RTMP-start and WHEP modes. CPU per unit is read from
  `/proc/<server pid>/stat` (the server process) or `/proc/self/task` (the load process), around
  the measured window only; warm-up is before the snapshots.
- The new-API harness — `media-roles-feat-server.rs` and `media-roles-feat-bench.rs` — is built
  only for feat and cur, because base lacks the fields: **the one harness difference** (as T41's
  `AKIO_IDLE_MS`): `RtmpConfig` `start_timeout`/`max_message_bytes`, `RtmpClientConfig` `on_state`/
  `stats`/`tls`, `HlsConfig` `prefix`/`formats`, `WhipConfig` `play_wait`/`max_play_waiters`,
  `RtspConfig` `on_request`/`idle_timeout`, SRT `push_with`/hooks, `mp4::Prober`.
- The HLS scenarios use a synthetic publisher (`h264_aac.flv`, real time) in the server; RTSP and
  WHEP likewise hold a synthetic publisher. The WHEP media engine is a mock: the `WhipServer`'s
  offer parse, hub check, waiter bookkeeping and answer write are the real code, no WebRTC media
  flows. HLS: 1 s segments, no parts, default MPEG-TS, `?format=fmp4` for the second format.
- The MP4 probe runs on `$DIR/mp4/large.mp4` (ffmpeg: 5 s of 64x48 25 fps H.264 + 48 kHz mono AAC,
  stream-looped 240x, `moov` at the front; a large sample table), or the `h264_aac.mp4` fixture
  when ffmpeg is absent. `Movie::from_bytes` of the same file is timed once for comparison, outside
  the probe's CPU.

## Scenarios

One run per (scenario, tree) per round, the scenario and tree orders rotating by round, one quiet
window, 7 rounds, 2 s loads (except the sans-io MP4 probe, which runs 200,000 probes: it is a
microbenchmark, not a 2 s load), CPUs pinned: base/feat/cur rows server CPUs 0-3 and load 4-11;
the in-process feat/cur rows (RTMPS, MP4) 2-9. Ports are 100-603 (below the ephemeral range; the
servers run as root), unique per row, to keep client ephemeral ports from colliding with a server.
No conntrack wait: the scenarios make a few hundred connections a round (100 players in the
fan-out), far from filling the table.

| Scenario | Trees | What it exercises (batch change) | What it does not exercise |
|---|---|---|---|
| RTMP fan-out, 100 players | base/feat/cur | A263: the egress's per-packet preamble `Option` check; an RTMP push of a synthetic stream and 100 RTMP pulls; delivered packets/s and the server's CPU per packet | the start deadline (armed at the default 30 s, never fired), refusals, `max_message_bytes`, play starts |
| RTMP push send rate | base/feat/cur | A298: the client's relaxed `fetch_add` per message; messages the server hub received/s and the load's CPU per message | `on_state` hook, reconnect/`Closed` paths, TLS |
| SRT push | base/feat/cur | A298: the per-send `tell()`/hooks `Option` check; SRT packets sent/s and the load's CPU per packet | `on_connect`/`on_close` hook bodies, source wait, A265's stream-ID query |
| HLS root, default | base/feat/cur | A266: the per-request path/prefix matching and format lookup with the default prefix and one format; playlist+segment requests/s and the server's CPU per request | prefix/formats (next row), HTTP-FLV, keys, multivariant, parts |
| HLS `/hls`, ts+fmp4 | feat/cur (`prefix`/`formats` absent at base) | A266: prefix `/hls` and both formats; playlist+segment requests/s for both formats and the server's CPU per request | HTTP-FLV prefix, per-format keys, multivariant, parts; no base counterpart |
| RTSP DESCRIBE, default | base/feat/cur | A264: the per-request `on_request` `Option` check and query handling with no hook; DESCRIBE requests/s and the server's CPU per request | `on_request` set (next row), `idle_timeout`, DESCRIBE authorization refusals, PLAY/SETUP |
| RTSP DESCRIBE, `on_request` set | feat/cur | A264: the hook `Option` check with a hook set (it returns `None`); requests/s and the server's CPU per request | a hook that answers, credentials, `idle_timeout`; no base counterpart |
| RTMP publish starts | base/feat/cur | A263: the start-deadline timer armed per connection; publish starts/s and the server's CPU per start | a start deadline that fires (tests cover), play starts, refusals |
| WHEP offers, publisher live | base/feat/cur | A267: the default `play_wait` 0 offer path; 201s/s and the server's CPU per offer (mock engine; the `WhipServer` logic is real) | real WebRTC media/ICE/DTLS, the wait (next row) |
| WHEP offers, `play_wait` | feat/cur | A267: offers held for a publisher that arrives after 1.5 s (2 s `play_wait`), then answered 201; 201s/s, server CPU per offer, the wait time | 404 when the wait expires, 503 past `max_play_waiters`, `close_all`, `republish_wait`, real media; no base counterpart |
| RTMPS push over TLS | feat/cur | A297: an RTMP push over `rtmps://` (self-signed certificate, server and client in one process); messages/s the hub received and the process's CPU per message (both ends) | reconnect, untrusted roots, `rtmps` pulls, the certificate's chain |
| MP4 probe | feat/cur | A295: the sans-io probe over a file with a large sample table; probes/s, CPU per probe, reads and read bytes per probe, against the full parse of the same file | real disk I/O (the file image is in memory; the probe is sans-io), other files/boxes/limits, building the index; no base counterpart |

- **Hygiene**: each row records the host, commit, 1-minute load, `quiet.state` and the `fit-llm`/
  `qwen4` states before and after the row, the strata CPU (ms/s) and every other process's CPU
  (ms/s; includes the strata processes as in T40), CONTENDED by the fixed rule (`fit-llm` active,
  or `qwen4` active and strata over 2% of a core, or another process over 50 ms/s) and
  CONTENDED_lost (quiet window not held). Rows stay in `raw` with their labels; CONTENDED and
  CONTENDED_lost rows are excluded from the medians and the ratios, and n per cell is the clean
  rows (the same rule as the T43 report's excluded rows).
- **Runner**: the T41 split driver (`tools/run.sh` → `go.sh` → `window.sh` → `driver.sh` →
  `row.sh`): short per-row processes, rows appended to `raw/rows.tsv` at once, a no-result row
  retried up to twice (then `raw/failed.txt`; four failed rows stop the driver), rows already on
  disk skipped on a resume, `setsid nohup` and quiet.sh windows restarted until `ALLDONE`.
- **Metric**: medians and min-max over the clean (uncontended) rows, n per cell; the ratio of the
  medians and the median (min-max) of the same-round ratios, both labelled; base/feat/cur for the
  seven base-API rows, feat/cur (cur/feat ratio) for the five new-API rows. Contended rows are
  kept in `raw` and excluded; if a cell's clean n is below 2 the full window is rerun fresh
  rather than pooling a thin set. `raw/summary.md` also lists the settings of each row from its
  extras.

## Reproduce

One command, from the working machine to the benchmark host (192.168.1.3, `root`, key
`~/.ssh/id_ed25519_llm51`; `DIR=/root/t44`), in one `quiet.sh run` window:

```sh
bench/results/media-roles-2026-12-16/tools/run.sh 7
bench/results/media-roles-2026-12-16/tools/run.sh fetch
bench/results/media-roles-2026-12-16/tools/run.sh clean
```

It extracts base and feat from git (`git archive`), syncs both and the worktree, copies the
base-compatible examples into base and feat (and the new-API examples into feat), builds
`media-roles-server`/`media-roles-bench` for all three (and `media-roles-feat-server`/
`media-roles-feat-bench` for feat and cur), prepares `$DIR/mp4/large.mp4` with ffmpeg when
available, launches the runner detached, polls it until `ALLDONE`/`STOP` (resuming it if it dies),
fetches `raw/`, and writes `raw/summary.md`. Locally (akio only): `cargo build --release -p
akio-media --example media-roles-server --example media-roles-bench --example
media-roles-feat-server --example media-roles-feat-bench`.

`quiet.sh` stops `fit-llm.service` and `gnome-remote-desktop` only; `qwen4.service` and its
`strata*` helpers are not stopped (per-row hygiene above). `/root/ha-*`, `/root/akio-bench` and
`/root/m15t41` are not touched. The baseline `df` is 50G at the handoff (49G while the build was there, 50G after the clean);
the host build is kept at `$DIR` for a rerun until `run.sh clean`.

The reported run was resumed: the first window reached 102 rows and was stopped by `STOP` when
the external `ha-ws-run`/`gcannon` containers appeared (46 CONTENDED rows kept in `raw` and
excluded); after the host was quiet the remaining 115 rows ran (all clean). The 171 clean rows
give n 4-7 per cell, so the full 217-row rerun was not needed; see the report's window section.

## Files

- `tools/run.sh`: extracts base/feat, syncs, builds on the host, launches and polls the runner,
  fetches the raw data, writes the medians; `fetch` and `clean` subcommands.
- `tools/on-host-build.sh`: copies the examples and builds the harnesses for base, feat and cur;
  the MP4 fixture.
- `tools/row.sh`: one row (server + load, the load's `units`/`rate`/CPU, quiet/fit/qwen and other/
  strata hygiene).
- `tools/driver.sh`: the resumable 7 rounds × 12 scenarios × tree set walk (skips rows in
  `rows.tsv`, retries, `STOP` after four failed rows, `ALLDONE`).
- `tools/window.sh`: restarts the driver until `ALLDONE`/`STOP`.
- `tools/go.sh`: opens `quiet.sh run` windows until `ALLDONE`/`STOP`.
- `tools/medians.py`: the tables.
- `raw/`: the run's data and logs (rows, failed.txt absent, the window and per-row logs, before/after, host-after-clean).

## What the row needs

The row is **benchmarked: yes**, **optimized: yes (checked, no further pass; no production
change)**. The run measured the left's four (RTMP fan-out 100 players, RTMP push send rate, SRT
push, HLS prefix+formats; the default-path A/B for HLS is base/feat/cur, the prefix+formats row
is feat/cur because base has no fields), plus RTSP defaults and the new-API RTMPS push, MP4 probe
and WHEP wait; the title's other modes are in the table with what each does and does not
exercise. The fan-out, push and HLS rows show no measurable cost, SRT push is noise-bound, and
the RTSP default path costs ~3.5-5.5% by rate and +3% CPU (the new per-request hook/query path);
the numbers, the window hygiene and the decision are in [report.md](report.md).

## Not measured

The RTMP start deadline firing and play starts; RTMP refusals (`Denied` codes), `max_message_bytes`;
the RTMP client `on_state` hook and reconnect/`Closed` paths; the SRT push `on_connect`/`on_close`
hooks, `source_wait` and A265's stream-ID query; `on_request` answering, RTSP credentials,
DESCRIBE authorization and `idle_timeout`; HTTP-FLV, HLS keys, multivariant and LL-HLS parts;
real WebRTC media/ICE/DTLS, WHEP 404 expiry, `max_play_waiters` 503, `close_all` and
`republish_wait`; RTMPS reconnect and untrusted roots; MP4 disk I/O, other files/boxes/limits, the
index build; TLS on the other protocols; other codecs/streams, sizes, connection counts, threads,
CPUs, io_uring and other scheduling modes, real networks; any production change.
