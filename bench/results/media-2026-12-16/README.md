# M15-T25: media server (RTMP, RTSP, HLS, hub) against mediamtx

**Run 2026-12-16 on the benchmark host (`gpu51`, `192.168.1.3`) under `quiet.sh`; results in
[report.md](report.md).** The DEV-PLAN row said there was no comparison against a reference
server; this directory holds the test stream recipe, the driver, the raw rows and the report.

## What was compared

Same publisher, same stream, same readers; the server differs.

- akio: [`crates/akio-media/examples/media-bench-server.rs`](../../../crates/akio-media/examples/media-bench-server.rs)
  — one hub with RTMP (`:1935`), RTSP over TCP (`:8554`) and HTTP (`:8080`: HTTP-FLV, HLS with
  2 s segments and 500 ms parts), the pieces of the guide examples; players wait for a publisher
  up to 10 s.
- mediamtx **v1.22.1**, the native Go binary from its GitHub release (not Docker), configured by
  environment: RTMP/RTSP/HLS on, RTSP TCP only, HLS on `:8080` with 2 s segments / 500 ms parts,
  WebRTC/SRT/API/metrics/pprof/playback off.
- Load: ffmpeg 6.1.1, one 1920x1080 25 fps H.264 (12 Mbit/s) + AAC stream (`tools/prep.sh`),
  published with `-c copy -re`, no transcoding; readers are ffmpeg (`-c copy -f flv` for RTMP and
  HLS; `-rtsp_transport tcp -map 0:v -c copy -f data` for RTSP, because akio's RTSP PLAY gives
  ffmpeg no PTS so the FLV/TS muxers refuse the packets). Same reader command for both servers.
- Scenarios: `rtmp` (1 reader), `rtmp8` (8 readers, the hub's fan-out), `rtsp` (1), `rtsp4` (4),
  `hls` (1). Both servers start fresh per scenario; readers start once the stream is readable.

Metrics: server CPU from `/proc/<pid>/stat` (`utime+stime`, 10 ms ticks) between two snapshots 8 s
apart, 3 s (5 s HLS) after the readers start; delivered bytes from the readers' output files over
the same window; 5 rounds, servers alternating order per scenario each round; medians and the
median per-round ratio. The load average recorded with every row was 0.0–0.2 (idle host;
`fit-llm` stopped and restored by `quiet.sh`; no container).

## Result

akio's server uses **0.24–0.63× mediamtx's server CPU per delivered byte** (0.24–0.65× on CPU-ms
alone): RTMP 1 reader 50 vs 110 ms CPU per 8 s (0.455), RTMP 8 readers 110 vs 460 ms (0.239),
RTSP/TCP 1 reader 110 vs 170 ms (0.647 CPU, 0.633 per byte), RTSP/TCP 4 readers 270 vs 420 ms
(0.643 CPU, 0.629 per byte), HLS 1 reader 70 vs 140 ms (0.467 CPU, 0.477 per byte). The delivered
bytes are the same for RTMP at one and eight readers; RTSP and HLS differ by up to ~2.2% between
the servers (12,058,624 vs 11,796,480 per RTSP reader, 48,234,496 vs 47,185,920 for four,
12,058,624 vs 12,320,768 for HLS). Table, µs per MB, per-stream CPU and ranges are in
[report.md](report.md).

## Files

- `tools/prep.sh` (the stream), `tools/run.sh` (the 5 rounds and the readiness wait).
- `raw/rows.tsv`: round, load average, server, scenario, readers, wall seconds, ticks, CPU ms,
  delivered bytes, MB/s, µs per MB; `raw/env.txt`: host, kernel, CPUs, load, df, mediamtx and
  ffmpeg versions, akio commit; `raw/run.log`: the window's `quiet.sh` log and the driver's output.
  The log's "stream not ready for mediamtx-hls" lines are the HLS readiness check looking for
  `EXT-X-TARGETDURATION` in mediamtx's multivariant playlist; the HLS readers still received the
  stream (the check now accepts any `EXTM3U`).

## Reproducing

```sh
# on the host: mediamtx binary and its mediamtx.yml at $W, tree at $W/src, build at $W/t
W=/root/m15t25 bash bench/results/media-2026-12-16/tools/prep.sh
W=/root/m15t25 /root/akio-bench/quiet.sh run bash -c \
    'cd /root/m15t25 && ROUNDS=5 T=8 WARM=3 WARM_HLS=5 bash tools/run.sh'
```

## Not measured

RTSP over UDP (TCP only for both); latency and player startup; HLS segment/part counts; other
publishers, codecs, bitrates or more than 8 readers; SRT and WebRTC/WHIP (not this row); SRS was
not used (mediamtx is the reference here). The host had no cmake and needed none: mediamtx is a
release binary, no system package was installed.
