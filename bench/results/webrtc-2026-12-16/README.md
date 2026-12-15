# WebRTC media path: same-run A/B (M15-T24)

**Status: method and harness — waiting for the benchmark window.** The code changes are the
`akio-rtp, akio-webrtc: fewer allocations per RTP packet` commit on team/TM1/M15-T24; this
directory is the same-run A/B that decides whether they are kept.

## What is compared

The base revision (`git merge-base main HEAD` of the branch, the previous main) against the
branch, each built into its own target directory from a `git archive` of its tree, run
interleaved under `quiet.sh` on gpu51 with `webrtc-bench` (default configuration: no estimator,
no pacing), CPUs 2-9, a fresh process per run.

Modes (the same example the earlier WebRTC A/Bs in docs/BENCHMARKS.md used):

- `media` — one-way VP8 RTP, 8 kB frames written as fast as they go out: MB/s at the receiver.
- `dc` — one data channel, 64 kB messages kept queued: MB/s.
- `audio` — one-way Opus, 160-byte frames on 48 kHz ticks of the wall clock: thousand frames/s
  and CPU microseconds per frame (the process's threads, `/proc/self/task/*/schedstat`).
- `video` — one-way VP8, 1000-byte single-packet frames on 90 kHz ticks: thousand frames/s and
  CPU microseconds per frame.

7 rounds of 5 s per side and mode, the order within a round reversed every other round, base
first on odd rounds. `±` and the per-round ratios come from `tools/medians.py`; the window's host,
load average, `df -h /`, commit and `fit-llm` state are in `raw/run.log` and `raw/before.txt` /
`raw/after.txt`.

## Reproduce

```sh
bench/results/webrtc-2026-12-16/tools/run.sh 7 5
bench/results/webrtc-2026-12-16/tools/run.sh clean   # frees /root/t24 (two target dirs)
```

It syncs the base revision (`git archive`) and the worktree, builds both with cargo under the
bench lock, runs the rounds in one `quiet.sh run` window, fetches `raw/runs.log`,
`raw/run.log`, `raw/env.txt` and writes the medians table to `raw/summary.md`. Numbers go into
docs/BENCHMARKS.md and the DEV-PLAN row only from that host under `quiet.sh`, never from a
macOS or loaded host (docs/rules.md rule 17). Local smoke runs of the example are for
correctness only.

## What the row needs

The DEV-PLAN section 4 row (WebRTC media and data channels) says **benchmarked: yes** and
**optimized: partial** (`901bb712`, `f4f98330`), with "Every recorded run is a regression
check; no pass on the media path itself" left. This pass is that pass: the A/B decides whether
the per-packet allocation cuts clear the +3% bar (and no regression in the other modes); if they
do, the row is yes/yes with the numbers cited, and if they do not the result is recorded as
measured-not-adopted and the code changes are not landed.
