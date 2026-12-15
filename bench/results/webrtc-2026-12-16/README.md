# WebRTC media path: same-run A/B (M15-T24)

**Status: measured 2026-12-16 on the benchmark host in two quiet windows; the figures, the
method as run and the decision (kept) are in [report.md](report.md).** This file is the method
and the reproduction.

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

## Where the numbers went

The DEV-PLAN section 4 row (WebRTC media and data channels) said **benchmarked: yes** and
**optimized: partial** (`901bb712`, `f4f98330`), with "Every recorded run is a regression
check; no pass on the media path itself" left. This pass is that pass: media +3.8% and +3.4% in
two windows, audio and video CPU per frame about 3% lower, `dc` and video rate unchanged or
better, no public API change; the row is now yes/yes with those numbers and the remaining
cut candidates (the payload copies into the RTP packet, the retransmission history and the SRTP
output; in-place SRTP protection and a batched UDP send, both API additions) in its left note.
`audio`'s paced frames/s is 0.976 in both windows: ADR-087's note that the rate is paced and
CPU per frame is the metric applies.
