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
    print("| case | paired a median (min-max) | paired b median (min-max) | paired c median (min-max) |")
    print("|---|---|---|---|")
    by_round = {}
    for r in rows:
        by_round.setdefault((r["case"], int(r["round"])), {})[r["tree"]] = r
    for case in sorted({c for c, _ in groups}):
        cols = []
        for k in "abc":
            xs = []
            for (c, _), d in by_round.items():
                if c != case or "base" not in d or "cur" not in d:
                    continue
                b, t = num(d["base"][k]), num(d["cur"][k])
                if b and t and b > 0 and t > 0:
                    xs.append(t / b)
            cols.append(
                "-" if not xs else "%.3f (%.3f-%.3f)" % (statistics.median(xs), min(xs), max(xs))
            )
        print(f"| {case} | {cols[0]} | {cols[1]} | {cols[2]} |")


if __name__ == "__main__":
    main(sys.argv[1])
