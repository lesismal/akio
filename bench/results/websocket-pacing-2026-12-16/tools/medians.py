#!/usr/bin/env python3
"""Medians of the M15-T38 comparison: WebSocket echo throughput on the tree before A236, the
A236 commit and the current tree, and the relay paced by hold_reads / on_drain against drops.

    bench/results/websocket-pacing-2026-12-16/tools/medians.py raw/ws.tsv raw/relay.tsv

ws.tsv: `tree<TAB>proto<TAB>round<TAB>msgs/s<TAB>cpu-us/msg<TAB>stalled<TAB>send-errors`;
relay.tsv: `mode<TAB>round<TAB>delivered<TAB>accepted<TAB>dropped<TAB>errors<TAB>holds<TAB>
drains<TAB>peak MiB<TAB>base MiB`. Per protocol: medians (min-max) of base, feat and cur, the ratio of the medians and
the median (min-max) of the same-round ratios, feat/base and cur/base, with CPU per message and
the stalled/error counts. Per relay mode: medians of delivered and accepted, drops, errors and
the peak memory.
"""
import collections
import statistics as st
import sys


def med(vals):
    return f"{st.median(vals):,.2f} ({min(vals):,.2f}-{max(vals):,.2f})"


def ratios(d, base):
    rs = [d[r] / base[r] for r in d if r in base and base[r]]
    if not rs:
        return None, None, None
    return st.median(rs), min(rs), max(rs)


def main():
    ws = collections.defaultdict(lambda: collections.Counter())
    cpu = collections.defaultdict(lambda: collections.Counter())
    ws_bad = collections.Counter()
    for line in open(sys.argv[1]):
        p = line.rstrip("\n").split("\t")
        if len(p) != 7 or p[0] == "tree":
            continue
        tree, proto, r = p[0], p[1], int(p[2])
        ws[proto][(tree, r)] = float(p[3])
        cpu[proto][(tree, r)] = float(p[4])
        ws_bad[(proto, tree)] += int(p[5]) + int(p[6])
    print("| Protocol | base msgs/s | feat msgs/s | cur msgs/s | feat/base medians | same-round | cur/base medians | same-round | CPU us/msg base / feat / cur | stalled+errors base/feat/cur |")
    print("|---|---:|---:|---:|---:|---|---:|---|---:|---|")
    for proto in ("h1", "h1m", "h2", "h3"):
        if not ws.get(proto):
            continue
        get = lambda t: [ws[proto][(t, r)] for r in sorted({r for (tt, r) in ws[proto] if tt == t})]
        b, f, c = get("base"), get("feat"), get("cur")
        fb, fmin, fmax = ratios({r: ws[proto][("feat", r)] for r in range(1, 8) if ("feat", r) in ws[proto]}, {r: ws[proto][("base", r)] for r in range(1, 8) if ("base", r) in ws[proto]})
        cb, cmin, cmax = ratios({r: ws[proto][("cur", r)] for r in range(1, 8) if ("cur", r) in ws[proto]}, {r: ws[proto][("base", r)] for r in range(1, 8) if ("base", r) in ws[proto]})
        def spread(v, lo, hi):
            if v is None:
                return "--"
            return f"{v:.3f} ({lo:.3f}-{hi:.3f})"
        cpuof = lambda t: st.median([cpu[proto][(t, r)] for r in range(1, 8) if (t, r) in cpu[proto]])
        print(
            f"| {proto} | {med(b)} | {med(f)} | {med(c)} | "
            f"{'--' if not st.median(b) else f'{st.median(f) / st.median(b):.3f}'} | {spread(fb, fmin, fmax)} | "
            f"{'--' if not st.median(b) else f'{st.median(c) / st.median(b):.3f}'} | {spread(cb, cmin, cmax)} | "
            f"{cpuof('base'):.2f} / {cpuof('feat'):.2f} / {cpuof('cur'):.2f} | "
            f"{ws_bad[(proto, 'base')]} / {ws_bad[(proto, 'feat')]} / {ws_bad[(proto, 'cur')]} |"
        )
    relay = collections.defaultdict(lambda: collections.defaultdict(dict))
    for line in open(sys.argv[2]):
        p = line.rstrip("\n").split("\t")
        if len(p) != 10 or p[0] == "mode":
            continue
        m, r = p[0], int(p[1])
        relay[m]["delivered"][r] = float(p[2])
        relay[m]["accepted"][r] = float(p[3])
        relay[m]["dropped"][r] = float(p[4])
        relay[m]["errors"][r] = float(p[5])
        relay[m]["holds"][r] = float(p[6])
        relay[m]["drains"][r] = float(p[7])
        relay[m]["peak"][r] = float(p[8])
        relay[m]["base"][r] = float(p[9])
    if not relay:
        return
    print()
    print("| Relay mode (cur) | delivered msgs/s | accepted msgs/s | dropped | send errors | holds | drains | peak VmRSS MiB | before MiB |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for m in ("paced", "drops", "queue"):
        if not relay.get(m) or not relay[m]["delivered"]:
            continue
        d = relay[m]
        print(
            f"| {m} | {med(list(d['delivered'].values()))} | {med(list(d['accepted'].values()))} | "
            f"{st.median(d['dropped'].values()):,.0f} | {st.median(d['errors'].values()):,.0f} | "
            f"{st.median(d['holds'].values()):,.0f} | {st.median(d['drains'].values()):,.0f} | "
            f"{med(list(d['peak'].values()))} | {st.median(d['base'].values()):,.1f} |"
        )


if __name__ == "__main__":
    main()
