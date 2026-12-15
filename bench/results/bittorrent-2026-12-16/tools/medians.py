#!/usr/bin/env python3
"""Medians of the M15-T26 BitTorrent client comparison: akio-bittorrent against libtorrent.

    bench/results/bittorrent-2026-12-16/tools/medians.py raw/runs.tsv

Rows are `pair<TAB>round<TAB>bytes<TAB>secs<TAB>mibps` from on-host.sh (pairs akio-akio, lt-lt,
akio-lt, lt-akio). Prints one Markdown table: per pair the rounds, median MiB/s, the min-max
of the rounds, the median seconds and the per-round ratio against lt-lt (the same-client
libtorrent pair; above 1.00 = faster than libtorrent's own pair).
"""
import collections
import statistics as st
import sys


def main():
    speed = collections.defaultdict(dict)
    secs = collections.defaultdict(dict)
    for line in open(sys.argv[1]):
        p = line.rstrip("\n").split("\t")
        if len(p) != 5 or p[0] == "pair" or p[4] == "FAILED":
            continue
        speed[p[0]][int(p[1])] = float(p[4])
        secs[p[0]][int(p[1])] = float(p[3])
    ref = speed.get("lt-lt", {})
    print("| Pair | rounds | median MiB/s | min-max MiB/s | median s | / lt-lt (per-round median, min-max) |")
    print("|---|---:|---:|---:|---:|---|")
    for pair in ("akio-akio", "lt-lt", "akio-lt", "lt-akio"):
        if not speed.get(pair):
            continue
        vals = list(speed[pair].values())
        ss = list(secs[pair].values())
        if pair == "lt-lt" or not ref:
            ratio = "1.00" if pair == "lt-lt" and ref else "--"
        else:
            rs = [speed[pair][r] / ref[r] for r in speed[pair] if r in ref]
            ratio = f"{st.median(rs):.2f} ({min(rs):.2f}-{max(rs):.2f})"
        print(
            f"| {pair} | {len(vals)} | {st.median(vals):,.1f} | {min(vals):,.1f}-{max(vals):,.1f} | "
            f"{st.median(ss):.2f} | {ratio} |"
        )


if __name__ == "__main__":
    main()
