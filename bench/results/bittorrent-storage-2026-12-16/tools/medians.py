#!/usr/bin/env python3
"""Medians of the M15-T34 comparison: a torrent's storage directory against its storage opener.

    bench/results/bittorrent-storage-2026-12-16/tools/medians.py raw/runs.tsv

Rows are `part<TAB>path<TAB>round<TAB>value` from on-host.sh (part add: us per add; part rate:
MiB/s of the download; part opener-calls: the opener closure's calls per round). Prints one
table: per part the dir and opener medians and min-max over the 7 rounds, the ratio of the
medians (opener / dir) and the median (min-max) of the 7 same-round ratios; the opener-call
counts and the expected one per torrent.
"""
import collections
import statistics as st
import sys

UNITS = {"add": "µs/add", "rate": "MiB/s"}


def main():
    vals = collections.defaultdict(lambda: collections.defaultdict(dict))
    calls = {}
    for line in open(sys.argv[1]):
        p = line.rstrip("\n").split("\t")
        if len(p) != 4 or p[0] == "part":
            continue
        if p[0] == "opener-calls":
            calls[int(p[2])] = float(p[3])
            continue
        vals[p[0]][p[1]][int(p[2])] = float(p[3])
    print("| Part | dir median (min-max) | opener median (min-max) | medians opener/dir | same-round opener/dir, median (min-max) |")
    print("|---|---:|---:|---:|---|")
    for part in ("add", "rate"):
        d, o = vals[part].get("dir", {}), vals[part].get("opener", {})
        if not d or not o:
            continue
        dv, ov = list(d.values()), list(o.values())
        ratio = st.median(ov) / st.median(dv) if st.median(dv) else 0.0
        rs = [o[r] / d[r] for r in o if r in d and d[r]]
        spread = f"{st.median(rs):.3f} ({min(rs):.3f}-{max(rs):.3f})" if rs else "--"
        print(
            f"| {part} ({UNITS[part]}) | {st.median(dv):,.1f} ({min(dv):,.1f}-{max(dv):,.1f}) | "
            f"{st.median(ov):,.1f} ({min(ov):,.1f}-{max(ov):,.1f}) | {ratio:.3f} | {spread} |"
        )
    if calls:
        cv = list(calls.values())
        print(
            f"| opener calls (one per torrent; expected adds + 1) | – | "
            f"{st.median(cv):.0f} ({min(cv):.0f}-{max(cv):.0f}) | – | – |"
        )


if __name__ == "__main__":
    main()
