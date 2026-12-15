# Media server: RTMP, RTSP, HLS and hub against mediamtx (M15-T25)

2026-12-16, the benchmark host (`gpu51`, `192.168.1.3`, AMD Ryzen 7 7800X3D, 8 cores / 16 threads,
Linux 7.0.0-44-generic), akio `acfc5001`, one window under `/root/akio-bench/quiet.sh run`
(`gnome-remote-desktop.service` and `fit-llm.service` stopped, performance profile, all restored on
exit). The question, from the DEV-PLAN row for the media server: there was no comparison against a
reference server (SRS, mediamtx).

**Answer: akio's media server uses 0.24–0.63× the server CPU of mediamtx v1.22.1 per delivered
byte, at the same load and with the same readers and publisher: RTMP one reader 50 vs 110 ms of
server CPU per 8 s (0.455 of mediamtx's CPU, and 0.455 per delivered byte — the bytes are equal),
RTMP eight readers (the hub's fan-out) 110 vs 460 ms (0.239), RTSP over TCP one reader 110 vs
170 ms (0.647 of the CPU; per-byte per-round median 0.633; the ratio of the per-MB medians,
9,122 vs 14,411, is 0.633 too), four RTSP readers 270 vs 420 ms (0.643 of the CPU; per-byte
per-round median 0.629; 5,598 vs 8,901 = 0.629), HLS one reader 70 vs 140 ms (0.467 of the CPU;
per-byte per-round median 0.477, range 0.438–0.550; the per-MB medians 5,805 vs 11,363 give
0.511). Both servers get the same ffmpeg publisher (12 Mbit/s H.264+AAC); in RTSP and HLS they
deliver slightly different byte counts (within ~2.2% either way, see Reading), which is why the
CPU-ms ratios and the per-delivered-byte ratios differ a little — both are listed. Nothing in
akio-media changed for this row.**

## What is compared

Same publisher, same stream, same readers; the server differs.

- **Servers.** akio: [`crates/akio-media/examples/media-bench-server.rs`](../../../crates/akio-media/examples/media-bench-server.rs)
  — one hub with the RTMP server (`:1935`), an RTSP server over TCP (`:8554`) and the HTTP
  playback (`:8080`: HTTP-FLV and HLS with 2 s segments and 500 ms parts), the pieces of the
  `guide-media` and `guide-media-rtsp` examples; players wait for a publisher up to 10 s
  (`play_wait`), as mediamtx's paths do. **mediamtx v1.22.1**, the native Go binary from
  `github.com/bluenviron/mediamtx/releases/download/v1.22.1/mediamtx_v1.22.1_linux_amd64.tar.gz`
  (not Docker), configured by environment: `MTX_RTMP=yes MTX_RTSP=yes MTX_HLS=yes`,
  `MTX_RTMPADDRESS=:1935 MTX_RTSPADDRESS=:8554 MTX_HLSADDRESS=:8080`,
  `MTX_RTSPTRANSPORTS=tcp`, `MTX_HLSSEGMENTDURATION=2s MTX_HLSPARTDURATION=500ms`,
  `MTX_WEBRTC=no MTX_SRT=no MTX_API=no MTX_METRICS=no MTX_PPROF=no MTX_PLAYBACK=no` (those
  servers and their idle goroutines are off so the measurement is the media path only), the
  shipped default `paths: all_others`. Both servers are one process; every scenario gets a fresh
  one.
- **Load.** ffmpeg 6.1.1 (the host's). The stream is one file, `tools/prep.sh`: 1920x1080 25 fps
  H.264 at 12 Mbit/s + AAC 128 kbit/s, 30 s, FLV (12.11 Mbit/s as probed). The publisher loops it
  with `-c copy -re`, no transcoding: `ffmpeg -re -stream_loop -1 -i stream.flv -c copy -f flv
  rtmp://127.0.0.1:1935/live/cam` (RTSP scenarios: `-f rtsp -rtsp_transport tcp
  rtsp://127.0.0.1:8554/live/cam`).
- **Readers**, all ffmpeg, one process each, after the stream is readable (ffprobe on the stream,
  or the HLS playlist):
  - RTMP: `ffmpeg -i rtmp://127.0.0.1:1935/live/cam -c copy -f flv out.flv`
  - RTSP/TCP: `ffmpeg -rtsp_transport tcp -i rtsp://127.0.0.1:8554/live/cam -map 0:v -c copy -f
    data out.bin` — akio's RTSP PLAY gives ffmpeg no PTS, so the FLV and MPEG-TS muxers refuse the
    packets (decoding works: the interop tests read RTSP with `-f null`); the data muxer writes
    the video RTP payloads as they arrive. Both servers get the same command; the bytes are the
    video track's, and both servers deliver the same RTP.
  - HLS: `ffmpeg -i http://127.0.0.1:8080/live/cam/index.m3u8 -c copy -f flv out.flv`
    (akio serves the media playlist directly, mediamtx a multivariant playlist that points at the
    stream playlist; the reader is the same).
- **Scenarios**: `rtmp` (one RTMP publisher, one RTMP reader), `rtmp8` (one publisher, eight RTMP
  readers — the hub's fan-out), `rtsp` (one RTSP/TCP publisher, one RTSP/TCP reader), `rtsp4`
  (four RTSP readers), `hls` (one RTMP publisher, one HLS reader).
- **Metrics.** Server CPU from `/proc/<pid>/stat` (`utime+stime`, 10 ms ticks): the process's
  ticks between two snapshots, 8 s apart, taken 3 s (5 s for HLS) after the readers start.
  Delivered bytes from the readers' output files over the same window (each reader's file grows
  by the delivered payload; RTMP servers deliver 12.06 MB per reader per 8 s). CPU per MB is
  `ticks × 10000 µs / MB`; "CPU per stream" is the CPU-ms per second of one publisher's stream.
  The 10 ms tick is the resolution: the smallest row is 5 ticks, so a single round is ±10 ms
  (about ±20% there), which is why the range over rounds is shown. 5 rounds; within each round
  the two servers alternate order per scenario; the per-tool numbers are medians, and the
  `akio/mediamtx` columns are the median of the per-round ratios. The per-byte column is the
  median of the per-round per-byte ratios; the µs/MB tables are the medians of each tool's own
  values, so the ratio of those two medians can differ a little from the per-byte median (HLS:
  5,805 / 11,363 = 0.511 against the per-round median 0.477).
- **Host.** The load average recorded with every row was 0.0–0.2 (the host was idle; `fit-llm`
  stopped by `quiet.sh` for the window, no container, no other bench). One earlier run is not
  kept: the RTSP reader then wrote FLV and got no bytes from akio (the PTS issue above); the
  data muxer reader is what the numbers come from.

## Results

| scenario | readers | delivered MB/s akio / mediamtx | server CPU ms per 8 s, akio (range) | mediamtx (range) | akio / mediamtx, CPU | akio / mediamtx, per delivered byte |
|---|---:|---:|---:|---:|---:|---:|
| RTMP, 1 reader | 1 | 1.506 / 1.506 | 50 (50–70) | 110 (110–130) | 0.455 (0.385–0.636) | **0.455** (0.385–0.636) |
| RTMP, 8 readers (hub) | 8 | 12.039 / 12.039 | 110 (110–110) | 460 (440–490) | 0.239 (0.224–0.250) | **0.239** (0.224–0.250) |
| RTSP/TCP, 1 reader | 1 | 1.506 / 1.474 | 110 (100–110) | 170 (160–180) | 0.647 (0.556–0.688) | **0.633** (0.556–0.687) |
| RTSP/TCP, 4 readers | 4 | 6.023 / 5.892 | 270 (260–270) | 420 (410–460) | 0.643 (0.587–0.659) | **0.629** (0.574–0.644) |
| HLS, 1 reader | 1 | 1.506 / 1.539 | 70 (60–70) | 140 (130–150) | 0.467 (0.429–0.538) | **0.477** (0.438–0.550) |

Per delivered MB (median over the rounds), µs of server CPU:

| scenario | akio µs/MB | mediamtx µs/MB |
|---|---:|---:|
| RTMP, 1 reader | 4,146 | 9,122 |
| RTMP, 8 readers | 1,140 | 4,768 |
| RTSP/TCP, 1 reader | 9,122 | 14,411 |
| RTSP/TCP, 4 readers | 5,598 | 8,901 |
| HLS, 1 reader | 5,805 | 11,363 |

Per stream-second (one publisher's stream, CPU ms per second of the 8 s window, i.e. % of one
core): akio 6.25 (RTMP 1 reader), 13.75 (RTMP 8 readers), 13.75 (RTSP 1), 33.75 (RTSP 4), 8.75
(HLS); mediamtx 13.75, 57.5, 21.25, 52.5, 17.5.

## Reading

- **akio uses 0.24–0.63× mediamtx's server CPU per delivered byte** (0.24–0.65× on CPU-ms
  alone), i.e. mediamtx costs 1.6–4.2× what akio costs in this workload: the widest gap is the
  hub's fan-out (eight RTMP readers, 110 vs 460 ms per 8 s at the same bytes, 4.2×) and the
  narrowest RTSP (1.6× per byte).
- **The fan-out is where the difference grows**: one reader to eight readers takes akio from 50 to
  110 ms (+60 ms) and mediamtx from 110 to 460 ms (+350 ms), for 8× the delivered bytes. akio's
  hub hands one parsed packet to all subscribers; mediamtx's relay runs a goroutine per reader
  and its own buffering.
- **The delivered bytes are not the same in every scenario.** RTMP and RTMP/8 deliver the same
  bytes on both servers (1.506 MB/s per reader = 12.05 Mbit/s; 12.039 MB/s for eight readers).
  RTSP/TCP delivers 12,058,624 bytes per reader per 8 s on akio against 11,796,480 on mediamtx
  (some rounds 12,058,624), RTSP/TCP four readers 48,234,496 against 47,185,920, and HLS
  12,058,624 against 12,320,768 — within ~2.2% either way. The CPU-ms ratios and the
  per-delivered-byte ratios therefore differ a little (RTSP 0.647 vs 0.633, RTSP/4 0.643 vs
  0.629, HLS 0.467 vs 0.477); the table gives both and the per-byte one is the cost comparison.
  (The per-byte numbers are medians of the per-round ratios; the ratio of the µs/MB medians is
  0.633 for RTSP, 0.629 for RTSP/4 and 0.511 for HLS — the first two agree, HLS does not because
  the per-round ratios scatter. The ranges next to them show that scatter.)
  RTSP/TCP's bytes are the video track only (the reader's `-map 0:v`), which is also why they
  read 1.506 / 1.474 MB/s.
- **HLS** compares delivery throughput and CPU for one 12 Mbit/s stream: akio 70 ms vs mediamtx
  140 ms per 8 s. Player startup (first segment, first frame) and segment counts are not part of
  this; both servers were told the same 2 s segments and 500 ms parts.
- **The ticks are coarse** (10 ms): the smallest rows (5–7 ticks) carry ±10 ms per round; the
  medians and the per-round ratios' ranges show that, and the larger rows (RTSP, fan-out) are
  well inside it.
- **No optimisation was done** for this row; akio-media is unchanged apart from the benchmark
  server example under `examples/`.

## Not measured

- **RTSP over UDP**: both servers were driven over TCP only (`MTX_RTSPTRANSPORTS=tcp`; akio's
  bench server has no UDP listener), so the UDP RTP path is not compared.
- **Latency** (publish to play, player startup) and HLS segment/part counts.
- **RTSP PLAY's missing PTS with ffmpeg** (noted above): akio's RTSP server delivers RTP that
  ffmpeg's RTSP demuxer cannot turn into timestamps for the muxers; decoding works, the interop
  tests read with `-f null`. The benchmark's RTSP readers therefore write the video packets with
  the data muxer. The RTSP play path is measured for CPU and bytes, not re-muxed for playback.
- **Other publishers/readers** than ffmpeg (OBS, GStreamer), other codecs than H.264+AAC, other
  resolutions/bitrates, more than 8 readers, SRT and WebRTC/WHIP (not this row).
- **SRS** was not used: mediamtx is the reference here (native binary, no build, no Docker); a
  second reference would be another task.

## Reproducing

`bench/results/media-2026-12-16/tools/prep.sh` makes the stream, `tools/run.sh` runs the 5 rounds
under `quiet.sh` (its `wait_stream` waits for the stream before the readers; the run's log shows
"stream not ready for mediamtx-hls" because the check looked for `EXT-X-TARGETDURATION` in
mediamtx's multivariant playlist — the HLS readers still received the stream, the script now
accepts any `EXTM3U`); raw rows ([raw/rows.tsv](raw/rows.tsv): round, load average, server,
scenario, readers, wall seconds, ticks, CPU ms, delivered bytes, MB/s, µs per MB), the environment
([raw/env.txt](raw/env.txt): host, kernel, CPUs, load, df, mediamtx version, ffmpeg version, akio
commit) and the window's `quiet.sh` log ([raw/run.log](raw/run.log)) are next to this file. The
mediamtx binary, the stream, the Rust target and the run directories lived in `/root/m15t25` and
were removed at close; no system package was installed for this run.
