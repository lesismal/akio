#!/usr/bin/env python3
"""Median a/b/c per (case, tree) of the M15-T19 rows.tsv, and cur/base ratios of a."""
import csv
import statistics
import sys


def num(s):
    try:
        return float(s)
    except (TypeError, ValueError):
        return None


def main(path):
    rows = list(csv.DictReader(open(path), delimiter="\t"))
    groups = {}
    for r in rows:
        key = (r["case"], r["tree"])
        groups.setdefault(key, []).append(r)
    print("| case | tree | n | a median | b median | c median |")
    print("|---|---|---:|---:|---:|---:|")
    med = {}
    for (case, tree) in sorted(groups):
        rs = groups[(case, tree)]
        vals = []
        for k in "abc":
            xs = [num(r[k]) for r in rs if num(r[k]) is not None]
            vals.append(statistics.median(xs) if xs else None)
        med[(case, tree)] = vals
        def fmt(v):
            return "-" if v is None else ("%.3f" % v)
        print(f"| {case} | {tree} | {len(rs)} | {fmt(vals[0])} | {fmt(vals[1])} | {fmt(vals[2])} |")
    print()
    print("| case | cur/base a (median of medians) | cur/base b | cur/base c |")
    print("|---|---:|---:|---:|")
    for case in sorted({c for c, _ in groups}):
        b = med.get((case, "base"))
        c = med.get((case, "cur"))
        if not b or not c:
            continue
        out = []
        for i in range(3):
            out.append("-" if not b[i] or not c[i] else "%.3f" % (c[i] / b[i]))
        print(f"| {case} | {out[0]} | {out[1]} | {out[2]} |")


if __name__ == "__main__":
    main(sys.argv[1])
