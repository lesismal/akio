#!/usr/bin/env python3
"""Medians of the M15-T24 WebRTC A/B: the base build against the branch, per webrtc-bench mode.

    bench/results/webrtc-2026-12-16/tools/medians.py raw/runs.log

The log has `# round N <mode> <base|new>` markers before each `BENCH <mode> <v> [<v2>]` line.
`media` and `dc` report MB/s; `audio` and `video` report thousand frames per second and CPU
microseconds per frame (the sender is paced by the wall clock, so the CPU column is the one to
read). Prints one Markdown table with the medians of each side, the ratio of the medians and the
median (min-max) of the per-round ratios (below 1.00 = the branch is faster).
"""
import collections
import re
import statistics as st
import sys

MARK = re.compile(r"^# round (\d+) (\w+) (base|new)")
BENCH = re.compile(r"^BENCH (\S+) ([0-9.]+)(?: ([0-9.]+))?")


def main():
    cur = None
    d = collections.defaultdict(lambda: {"base": [], "new": []})
    for line in open(sys.argv[1]):
        m = MARK.match(line)
        if m:
            cur = (m.group(2), m.group(3), int(m.group(1)))
            continue
        m = BENCH.match(line)
        if m and cur:
            mode, ver, _r = cur
            vals = [float(m.group(2))]
            if m.group(3):
                vals.append(float(m.group(3)))
            d[mode][ver].append(vals)
    print("| Mode | metric | base median | new median | new / base (medians) | per-round ratio median (min-max) |")
    print("|---|---|---:|---:|---:|---|")
    for mode, sides in d.items():
        b, n = sides["base"], sides["new"]
        if not b or not n:
            continue
        k = len(b[0])
        names = ["MB/s"] if k == 1 else ["thousand frames/s", "CPU us/frame"]
        for i in range(k):
            bv = [v[i] for v in b]
            nv = [v[i] for v in n]
            if len(bv) != len(nv):
                print(f"| {mode} | {names[i]} | -- | -- | -- | rounds differ: {len(bv)} base vs {len(nv)} new |")
                continue
            bm, nm = st.median(bv), st.median(nv)
            rats = [y / x for x, y in zip(bv, nv)]
            print(
                f"| {mode} | {names[i]} | {bm:.1f} | {nm:.1f} | {nm / bm:.3f} | "
                f"{st.median(rats):.3f} ({min(rats):.3f}-{max(rats):.3f}) |"
            )


if __name__ == "__main__":
    main()
