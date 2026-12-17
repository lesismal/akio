#!/usr/bin/env python3
"""Medians of the M15-T47 comparison: akio-socks and HTTP CONNECT tunnel half-close and early data
(ADR-191 phase 3, akit A312), base (575ab8fe0) vs feat (ddeac74cd) vs cur (branch tree), plus
feat/cur-only half-close + early-data rows.

    bench/results/socks-halfclose-2026-12-17/tools/medians.py raw/rows.tsv
"""
import collections
import statistics as st
import sys

# (name, label, kind, digits, cpu_digits)
SCENARIOS = [
    ("socks-bulk-ws", "SOCKS5 bulk, work stealing (Gbit/s)", "rate", 2, 3),
    ("socks-bulk-el", "SOCKS5 bulk, event loops (Gbit/s)", "rate", 2, 3),
    ("socks-bulk-uring", "SOCKS5 bulk, io_uring (Gbit/s)", "rate", 2, 3),
    ("socks-echo-ws", "SOCKS5 64 B echo, work stealing (rt/s)", "rate", 0, 2),
    ("socks-echo-el", "SOCKS5 64 B echo, event loops (rt/s)", "rate", 0, 2),
    ("socks-echo-uring", "SOCKS5 64 B echo, io_uring (rt/s)", "rate", 0, 2),
    ("connect-bulk-ws", "HTTP CONNECT bulk, work stealing (Gbit/s)", "rate", 2, 3),
    ("connect-bulk-el", "HTTP CONNECT bulk, event loops (Gbit/s)", "rate", 2, 3),
    ("connect-bulk-uring", "HTTP CONNECT bulk, io_uring (Gbit/s)", "rate", 2, 3),
    ("connect-echo-ws", "HTTP CONNECT 64 B echo, work stealing (rt/s)", "rate", 0, 2),
    ("connect-echo-el", "HTTP CONNECT 64 B echo, event loops (rt/s)", "rate", 0, 2),
    ("connect-echo-uring", "HTTP CONNECT 64 B echo, io_uring (rt/s)", "rate", 0, 2),
    ("socks-mem-ws", "SOCKS5 memory, work stealing (2,000 tunnels)", "mem", 0, 0),
    ("socks-mem-el", "SOCKS5 memory, event loops (2,000 tunnels)", "mem", 0, 0),
    ("socks-mem-uring", "SOCKS5 memory, io_uring (2,000 tunnels)", "mem", 0, 0),
    ("connect-mem-ws", "HTTP CONNECT memory, work stealing (2,000 tunnels)", "mem", 0, 0),
    ("connect-mem-el", "HTTP CONNECT memory, event loops (2,000 tunnels)", "mem", 0, 0),
    ("connect-mem-uring", "HTTP CONNECT memory, io_uring (2,000 tunnels)", "mem", 0, 0),
    ("socks-halfclose-ws", "SOCKS5 early+half-close, work stealing (tunnels/s)", "hc", 0, 2),
    ("socks-halfclose-el", "SOCKS5 early+half-close, event loops (tunnels/s)", "hc", 0, 2),
    ("socks-halfclose-uring", "SOCKS5 early+half-close, io_uring (tunnels/s)", "hc", 0, 2),
    ("connect-halfclose-ws", "HTTP CONNECT early+half-close, work stealing (tunnels/s)", "hc", 0, 2),
    ("connect-halfclose-el", "HTTP CONNECT early+half-close, event loops (tunnels/s)", "hc", 0, 2),
    ("connect-halfclose-uring", "HTTP CONNECT early+half-close, io_uring (tunnels/s)", "hc", 0, 2),
]
TREES = ("base", "feat", "cur")


def med(vals, digits=0):
    fmt = f"{{:,.{digits}f}}"
    return f"{fmt.format(st.median(vals))} ({fmt.format(min(vals))}-{fmt.format(max(vals))})"


def ratio_of_medians(num, den):
    if not num or not den:
        return None
    n = st.median(list(num.values()))
    d = st.median(list(den.values()))
    return None if not d else n / d


def same_round(num, den):
    rs = [num[r] / den[r] for r in num if r in den and den[r]]
    if not rs:
        return None, None, None
    return st.median(rs), min(rs), max(rs)


def spread(ratio, lo, hi):
    if ratio is None:
        return "--"
    return f"{ratio:.3f} ({lo:.3f}-{hi:.3f})"


def extra_dict(v):
    d = {}
    for tok in v["extras"].split():
        if "=" in tok:
            k, val = tok.split("=", 1)
            d[k] = val
    return d


def main():
    rows = collections.defaultdict(dict)
    for line in open(sys.argv[1]):
        p = line.rstrip("\n").split("\t")
        if len(p) != 23 or p[0] == "round":
            continue
        sc, tree, r = p[4], p[3], int(p[0])
        rows[sc][(tree, r)] = {
            "rate": float(p[5]),
            "cpu": float(p[6]),
            "units": float(p[9]),
            "errors": int(p[10]),
            "load1": p[11],
            "q0": p[12],
            "q1": p[13],
            "f0": p[14],
            "f1": p[15],
            "w0": p[16],
            "w1": p[17],
            "strata": float(p[18]),
            "other": float(p[19]),
            "contended": p[20],
            "lost": p[21],
            "extras": p[22],
        }

    def clean(sc, tree):
        return {
            r: v
            for (t, r), v in rows[sc].items()
            if t == tree and v["contended"] != "yes" and v["lost"] != "yes"
        }

    def series(sc, tree, key):
        return {r: v[key] for r, v in clean(sc, tree).items()}

    def extra_series(sc, tree, key):
        out = {}
        for r, v in clean(sc, tree).items():
            e = extra_dict(v)
            if key in e:
                try:
                    out[r] = float(e[key])
                except ValueError:
                    pass
        return out

    # Table 1: bulk & echo (base/feat/cur)
    print("| Scenario | n (base/feat/cur) | base | feat | cur | feat/base ratio of medians | feat/base same-round median (min-max) | cur/base ratio of medians | cur/base same-round median (min-max) | CPU (s/GB or us/rt) base / feat / cur |")
    print("|---|---:|---:|---:|---:|---:|---|---:|---|---|")
    for sc, label, kind, digits, cdigits in SCENARIOS:
        if kind != "rate" or not rows.get(sc):
            continue
        rates = {t: series(sc, t, "rate") for t in TREES}
        cpus = {t: series(sc, t, "cpu") for t in TREES}
        fb = ratio_of_medians(rates["feat"], rates["base"])
        cb = ratio_of_medians(rates["cur"], rates["base"])
        fr = same_round(rates["feat"], rates["base"])
        cr = same_round(rates["cur"], rates["base"])
        ns = "/".join(str(len(rates[t])) for t in TREES)
        rt = ["--" if not rates[t] else med(list(rates[t].values()), digits) for t in TREES]
        cpu_txt = " / ".join(
            "--" if not cpus[t] else f"{st.median(list(cpus[t].values())):.{cdigits}f}"
            for t in TREES
        )
        print(
            f"| {label} | {ns} | {rt[0]} | {rt[1]} | {rt[2]} | "
            f"{'--' if fb is None else f'{fb:.3f}'} | {spread(*fr)} | "
            f"{'--' if cb is None else f'{cb:.3f}'} | {spread(*cr)} | {cpu_txt} |"
        )

    # Table 2: memory per tunnel (base/feat/cur)
    print()
    print("| Scenario | n (base/feat/cur) | RSS B/tunnel base / feat / cur | RSS feat-base (B) | Heap B/tunnel base / feat / cur | Heap feat-base (B) | Allocs/tunnel base / feat / cur |")
    print("|---|---:|---|---:|---|---:|---|")
    for sc, label, kind, _, _ in SCENARIOS:
        if kind != "mem" or not rows.get(sc):
            continue
        ns = "/".join(str(len(clean(sc, t))) for t in TREES)
        rss = {t: extra_series(sc, t, "rss-per-tunnel") for t in TREES}
        heap = {t: extra_series(sc, t, "heap-per-tunnel") for t in TREES}
        allocs = {t: extra_series(sc, t, "allocs-per-tunnel") for t in TREES}
        rss_txt = " / ".join(
            "--" if not rss[t] else f"{st.median(list(rss[t].values())):,.0f}" for t in TREES
        )
        heap_txt = " / ".join(
            "--" if not heap[t] else f"{st.median(list(heap[t].values())):,.1f}" for t in TREES
        )
        alloc_txt = " / ".join(
            "--" if not allocs[t] else f"{st.median(list(allocs[t].values())):.2f}" for t in TREES
        )
        rss_d = (
            f"{st.median(list(rss['feat'].values())) - st.median(list(rss['base'].values())):+.0f}"
            if rss["base"] and rss["feat"]
            else "--"
        )
        heap_d = (
            f"{st.median(list(heap['feat'].values())) - st.median(list(heap['base'].values())):+.1f}"
            if heap["base"] and heap["feat"]
            else "--"
        )
        print(f"| {label} | {ns} | {rss_txt} | {rss_d} | {heap_txt} | {heap_d} | {alloc_txt} |")

    # Table 3: half-close + early data (feat/cur only)
    print()
    print("| Scenario (new behavior; feat/cur only) | n (feat/cur) | feat | cur | cur/feat ratio of medians | cur/feat same-round median (min-max) | CPU us/tunnel feat / cur |")
    print("|---|---:|---:|---:|---:|---|---|")
    for sc, label, kind, digits, cdigits in SCENARIOS:
        if kind != "hc" or not rows.get(sc):
            continue
        rates = {t: series(sc, t, "rate") for t in ("feat", "cur")}
        cpus = {t: series(sc, t, "cpu") for t in ("feat", "cur")}
        cf = ratio_of_medians(rates["cur"], rates["feat"])
        cr = same_round(rates["cur"], rates["feat"])
        ns = "/".join(str(len(rates[t])) for t in ("feat", "cur"))
        rt = ["--" if not rates[t] else med(list(rates[t].values()), digits) for t in ("feat", "cur")]
        cpu_txt = " / ".join(
            "--" if not cpus[t] else f"{st.median(list(cpus[t].values())):.{cdigits}f}"
            for t in ("feat", "cur")
        )
        print(
            f"| {label} | {ns} | {rt[0]} | {rt[1]} | "
            f"{'--' if cf is None else f'{cf:.3f}'} | {spread(*cr)} | {cpu_txt} |"
        )

    # Table 4: hygiene
    print()
    print("| Scenario | rows (base/feat/cur) | other ms/s (min-max) | strata ms/s (min-max) | quiet present | fit-llm active | qwen4 active | CONTENDED rows (base/feat/cur) | CONTENDED_lost rows (base/feat/cur) | errors |")
    print("|---|---|---:|---:|---:|---:|---:|---|---|---:|")
    for sc, label, _, _, _ in SCENARIOS:
        if not rows.get(sc):
            continue
        allv = list(rows[sc].values())
        others = [v["other"] for v in allv]
        stratas = [v["strata"] for v in allv]
        quiet = sum(1 for v in allv if v["q0"] == "present" and v["q1"] == "present")
        fit = sum(1 for v in allv if v["f0"] == "active" or v["f1"] == "active")
        qwen = sum(1 for v in allv if v["w0"] == "active" or v["w1"] == "active")
        errs = sum(v["errors"] for v in allv)

        def per_tree(kind_k):
            out = []
            for t in TREES:
                tv = [v for (tt, r), v in rows[sc].items() if tt == t]
                if not tv:
                    out.append("-")
                elif kind_k == "rows":
                    out.append(str(len(tv)))
                else:
                    out.append(str(sum(1 for v in tv if v[kind_k] == "yes")))
            return "/".join(out)

        print(
            f"| {label} | {per_tree('rows')} | {min(others):.1f}-{max(others):.1f} | "
            f"{min(stratas):.1f}-{max(stratas):.1f} | {quiet}/{len(allv)} | {fit}/{len(allv)} | "
            f"{qwen}/{len(allv)} | {per_tree('contended')} | {per_tree('lost')} | {errs} |"
        )

    low = []
    for sc, label, _, _, _ in SCENARIOS:
        if not rows.get(sc):
            continue
        for t in TREES:
            if not any(tt == t for (tt, r) in rows[sc]):
                continue
            n = len(clean(sc, t))
            if n < 2:
                low.append(f"{label} / {t}: n={n}")
    if low:
        print()
        print("WARN clean rows below 2 per cell:")
        for w in low:
            print(f"- {w}")


if __name__ == "__main__":
    main()
