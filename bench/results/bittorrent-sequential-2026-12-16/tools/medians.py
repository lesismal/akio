#!/usr/bin/env python3
"""Medians of the M15-T32 comparison: bt-bench's leecher in order against rarest first.

    bench/results/bittorrent-sequential-2026-12-16/tools/medians.py raw/runs.tsv

Rows are `variant<TAB>round<TAB>transfer<TAB>mibps<TAB>files_in_order<TAB>file0_pct<TAB>fp_us
<TAB>fp_ok` from on-host.sh. Per variant and round the rate is statistics.median of that
round's 8 transfers (the mean of the two middle values; bt-bench prints the upper middle
instead, which gives 2,254.9 and 2,334.4 for the medians of its seven printed round medians,
the same ratio 1.035). The table gives the median of the 7 round medians with the min-max of
the 7, the ratio of those medians (in order / rarest first) and the median (min-max) of the 7
same-round ratios (each round's in-order median over that same round's rarest-first median);
then the file order, the completion of file 0 and file_progress over all 56 transfers.
"""
import collections
import statistics as st
import sys


def main():
    rate = collections.defaultdict(lambda: collections.defaultdict(list))
    order = collections.defaultdict(list)
    pct = collections.defaultdict(list)
    us = collections.defaultdict(list)
    ok = collections.defaultdict(collections.Counter)
    for line in open(sys.argv[1]):
        p = line.rstrip("\n").split("\t")
        if len(p) != 8 or p[0] == "variant":
            continue
        v, r = p[0], int(p[1])
        rate[v][r].append(float(p[3]))
        order[v].append(float(p[4]))
        pct[v].append(float(p[5]))
        us[v].append(float(p[6]))
        ok[v][p[7]] += 1
    names = {"rarest": "rarest first", "sequence": "in order (sequential)"}
    med = {v: {r: st.median(xs) for r, xs in rate[v].items()} for v in rate}
    print("| Metric | rarest first | in order (sequential) | in order / rarest first |")
    print("|---|---:|---:|---:|")
    ra, se = med.get("rarest", {}), med.get("sequence", {})
    a = [ra[r] for r in sorted(ra)]
    b = [se[r] for r in sorted(se)]
    if a and b:
        ratio = st.median(b) / st.median(a)
        rs = [se[r] / ra[r] for r in sorted(ra) if r in se and ra[r]]
        print(
            f"| MiB/s, median of the {len(a)} round medians (min-max) | {st.median(a):,.1f} ({min(a):,.1f}-{max(a):,.1f}) | "
            f"{st.median(b):,.1f} ({min(b):,.1f}-{max(b):,.1f}) | {ratio:.3f} |"
        )
        print(f"| same-round ratio, median (min-max) | | | {st.median(rs):.3f} ({min(rs):.3f}-{max(rs):.3f}) |")
    print(
        f"| files completed in index order, median of {len(order['rarest'])} (min-max) | "
        f"{st.median(order['rarest']):.0f} (min {min(order['rarest']):.0f}, max {max(order['rarest']):.0f}) of 8 | "
        f"{st.median(order['sequence']):.0f} (min {min(order['sequence']):.0f}, max {max(order['sequence']):.0f}) of 8 | |"
    )
    print(
        f"| file 0's bytes all had, median % of the transfer (min-max) | "
        f"{st.median(pct['rarest']):.0f} ({min(pct['rarest']):.0f}-{max(pct['rarest']):.0f}) | "
        f"{st.median(pct['sequence']):.0f} ({min(pct['sequence']):.0f}-{max(pct['sequence']):.0f}) | |"
    )
    print(
        f"| file_progress() per call, us, median (min-max) | "
        f"{st.median(us['rarest']):.1f} ({min(us['rarest']):.1f}-{max(us['rarest']):.1f}) | "
        f"{st.median(us['sequence']):.1f} ({min(us['sequence']):.1f}-{max(us['sequence']):.1f}) | |"
    )
    print(
        f"| file_progress() returned every file's length | {ok['rarest'].get('ok', 0)}/{sum(ok['rarest'].values())} | "
        f"{ok['sequence'].get('ok', 0)}/{sum(ok['sequence'].values())} | |"
    )


if __name__ == "__main__":
    main()
