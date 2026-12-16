#!/usr/bin/env python3
"""Medians of the M15-T36 comparison: the tracker store before A285 against the tree with it,
and its bound / settings-in-place / hooks variants on the new tree.

    bench/results/tracker-store-2026-12-16/tools/medians.py raw/bench.tsv raw/variants.tsv

bench.tsv: `tree<TAB>mode<TAB>round<TAB>announces/s<TAB>answer bytes`; variants.tsv:
`variant<TAB>round<TAB>a<TAB>b<TAB>c<TAB>d` (a, b the baseline and variant announces/s; c, d
the evidence). Per mode: base and new medians (min-max) over the 7 rounds, the ratio of the
medians (new / base), the median (min-max) of the 7 same-round ratios, and the answer bytes.
Per variant: the same for baseline and variant, and the evidence columns.
"""
import collections
import statistics as st
import sys


def main():
    bench = collections.defaultdict(lambda: collections.defaultdict(dict))
    bbytes = collections.defaultdict(lambda: collections.defaultdict(dict))
    for line in open(sys.argv[1]):
        p = line.rstrip("\n").split("\t")
        if len(p) != 5 or p[0] == "tree":
            continue
        bench[p[1]][p[0]][int(p[2])] = float(p[3])
        bbytes[p[1]][p[0]][int(p[2])] = float(p[4])
    print("| Mode | base announces/s | new announces/s | medians new/base | same-round new/base | answer bytes base -> new |")
    print("|---|---:|---:|---:|---:|---|")
    for mode in ("udp", "udp-churn", "http-compact", "http-noncompact", "http-default", "http-churn"):
        b, n = bench[mode].get("base", {}), bench[mode].get("new", {})
        if not b or not n:
            continue
        bv, nv = list(b.values()), list(n.values())
        ratio = st.median(nv) / st.median(bv) if st.median(bv) else 0.0
        rs = [n[r] / b[r] for r in n if r in b and b[r]]
        spread = f"{st.median(rs):.3f} ({min(rs):.3f}-{max(rs):.3f})" if rs else "--"
        bb = st.median(list(bbytes[mode]["base"].values()))
        nb = st.median(list(bbytes[mode]["new"].values()))
        print(
            f"| {mode} | {st.median(bv):,.0f} ({min(bv):,.0f}-{max(bv):,.0f}) | {st.median(nv):,.0f} ({min(nv):,.0f}-{max(nv):,.0f}) | "
            f"{ratio:.3f} | {spread} | {bb:,.0f} -> {nb:,.0f} |"
        )
    var = collections.defaultdict(lambda: collections.defaultdict(dict))
    for line in open(sys.argv[2]):
        p = line.rstrip("\n").split("\t")
        if len(p) != 6 or p[0] == "variant":
            continue
        var[p[0]]["a"][int(p[1])] = float(p[2])
        var[p[0]]["b"][int(p[1])] = float(p[3])
        var[p[0]]["c"][int(p[1])] = float(p[4])
        var[p[0]]["d"][int(p[1])] = float(p[5])
    print()
    print("| Variant (new tree) | baseline announces/s | variant announces/s | medians variant/baseline | same-round ratio | evidence (median c, d) |")
    print("|---|---:|---:|---:|---:|---|")
    notes = {
        "hooks": "hook calls",
        "bound": "peers() base, bound=100",
        "settings": "peers() before, after",
    }
    for v in ("hooks", "bound", "settings"):
        if not var.get(v):
            continue
        a, b = list(var[v]["a"].values()), list(var[v]["b"].values())
        ratio = st.median(b) / st.median(a) if st.median(a) else 0.0
        rs = [var[v]["b"][r] / var[v]["a"][r] for r in var[v]["b"] if r in var[v]["a"] and var[v]["a"][r]]
        spread = f"{st.median(rs):.3f} ({min(rs):.3f}-{max(rs):.3f})" if rs else "--"
        c = st.median(list(var[v]["c"].values()))
        d = st.median(list(var[v]["d"].values()))
        print(
            f"| {v} | {st.median(a):,.0f} | {st.median(b):,.0f} | {ratio:.3f} | {spread} | "
            f"{notes[v]}: {c:,.0f}, {d:,.0f} |"
        )


if __name__ == "__main__":
    main()
