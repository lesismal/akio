#!/usr/bin/env python3
"""Medians of the M15-T28 comparison: closure vs accept_offer_with on an RtcServer.

    bench/results/peer-config-2026-12-16/tools/medians.py raw/runs.tsv

Rows are `part<TAB>path<TAB>round<TAB>value` from on-host.sh (`BENCH accept|setup|media|srv-cpu
<closure|with> <round> <value>`). Prints one Markdown table: per part the two paths' medians
and min-max, the ratio of the medians (with / closure) and the median (min-max) of the
per-round ratios.
"""
import collections
import statistics as st
import sys

UNITS = {"accept": "us/peer", "setup": "ms", "media": "MB/s", "srv-cpu": "us/MB"}


def main():
    vals = collections.defaultdict(lambda: collections.defaultdict(dict))
    for line in open(sys.argv[1]):
        p = line.rstrip("\n").split("\t")
        if len(p) != 4 or p[0] == "part":
            continue
        vals[p[0]][p[1]][int(p[2])] = float(p[3])
    print("| Part | unit | closure median (min-max) | with median (min-max) | medians with/closure | per-round with/closure (min-max) |")
    print("|---|---|---:|---:|---:|---|")
    for part in ("accept", "setup", "media", "srv-cpu"):
        c, w = vals[part].get("closure", {}), vals[part].get("with", {})
        if not c or not w:
            continue
        cv, wv = list(c.values()), list(w.values())
        ratio = st.median(wv) / st.median(cv) if st.median(cv) else 0.0
        rs = [w[r] / c[r] for r in w if r in c and c[r]]
        spread = f"{st.median(rs):.2f} ({min(rs):.2f}-{max(rs):.2f})" if rs else "--"
        print(
            f"| {part} | {UNITS[part]} | {st.median(cv):,.2f} ({min(cv):,.2f}-{max(cv):,.2f}) | "
            f"{st.median(wv):,.2f} ({min(wv):,.2f}-{max(wv):,.2f}) | {ratio:.2f} | {spread} |"
        )


if __name__ == "__main__":
    main()
