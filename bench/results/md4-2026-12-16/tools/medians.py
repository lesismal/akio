#!/usr/bin/env python3
"""Medians of the M15-T30 MD4 comparison: akio-crypto's Md4 against OpenSSL 3's MD4.

    bench/results/md4-2026-12-16/tools/medians.py raw/runs.tsv

Rows are `tool<TAB>op<TAB>round<TAB>value` from on-host.sh (`BENCH 16384-MB/s` and
`BENCH 32-ns` per tool). Prints one Markdown table: per operation the akio and OpenSSL
medians and min-max, the ratio of the medians (akio / openssl) and the median (min-max) of
the per-round ratios.
"""
import collections
import statistics as st
import sys

UNITS = {"16384-MB/s": "MB/s", "32-ns": "ns/digest"}


def main():
    vals = collections.defaultdict(lambda: collections.defaultdict(dict))
    for line in open(sys.argv[1]):
        p = line.rstrip("\n").split("\t")
        if len(p) != 4 or p[0] == "tool":
            continue
        vals[p[1]][p[0]][int(p[2])] = float(p[3])
    print("| Operation | unit | akio median (min-max) | OpenSSL median (min-max) | medians akio/openssl | per-round akio/openssl (min-max) |")
    print("|---|---|---:|---:|---:|---|")
    for op in ("16384-MB/s", "32-ns"):
        a, o = vals[op].get("akio", {}), vals[op].get("openssl", {})
        if not a or not o:
            continue
        av, ov = list(a.values()), list(o.values())
        ratio = st.median(av) / st.median(ov) if st.median(ov) else 0.0
        rs = [a[r] / o[r] for r in a if r in o and o[r]]
        spread = f"{st.median(rs):.2f} ({min(rs):.2f}-{max(rs):.2f})" if rs else "--"
        print(
            f"| {op} | {UNITS[op]} | {st.median(av):,.1f} ({min(av):,.1f}-{max(av):,.1f}) | "
            f"{st.median(ov):,.1f} ({min(ov):,.1f}-{max(ov):,.1f}) | {ratio:.2f} | {spread} |"
        )


if __name__ == "__main__":
    main()
