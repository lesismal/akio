#!/usr/bin/env python3
"""Medians of the M15-T42 comparison: HTTP/1.1 keep-alive and pipelined (origin form), h2c and
HTTP/3 requests, and the absolute-form request, on the tree before A200 (base), the A200 commit
(feat) and the current tree (cur).

    bench/results/http-targets-2026-12-16/tools/medians.py raw/rows.tsv

rows.tsv: `round<TAB>host<TAB>commit<TAB>tree<TAB>scenario<TAB>rps<TAB>cpu_us<TAB>dg_out<TAB>
dg_in<TAB>load1<TAB>fit_llm<TAB>qwen4<TAB>strata_ms_s<TAB>other_ms_s<TAB>contended`. Medians with
(min-max) over the rounds; the ratio of the medians (median of one side over the median of the
other) and the median (min-max) of the same-round ratios, both labelled; the per-row load and
CPU hygiene and the CONTENDED count.
"""
import collections
import statistics as st
import sys

SCENARIOS = [
    ("h1-keepalive", "HTTP/1.1 keep-alive (origin)"),
    ("h1-pipelined", "HTTP/1.1 pipelined 16 (origin)"),
    ("h2c", "h2c (HTTP/2 cleartext)"),
    ("h3", "HTTP/3"),
    ("h1-absolute", "HTTP/1.1 absolute form"),
    ("h1-origin-control", "HTTP/1.1 origin (in-process control)"),
]
TREES = ("base", "feat", "cur")


def med(vals, digits=0):
    fmt = f"{{:,.{digits}f}}"
    return f"{fmt.format(st.median(vals))} ({fmt.format(min(vals))}-{fmt.format(max(vals))})"


def ratio_of_medians(num, den):
    """The ratio of the two sides' medians: median(num.values()) / median(den.values()).

    Both sides are round -> value maps; take the values (st.median on a dict would take the
    median of the round keys).
    """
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


def main():
    rows = collections.defaultdict(dict)  # scenario -> (tree, round) -> dict
    for line in open(sys.argv[1]):
        p = line.rstrip("\n").split("\t")
        if len(p) != 15 or p[0] == "round":
            continue
        sc, tree, r = p[4], p[3], int(p[0])
        rows[sc][(tree, r)] = {
            "rps": float(p[5]),
            "cpu": float(p[6]) if p[6] else None,
            "dgo": float(p[7]) if p[7] else None,
            "dgi": float(p[8]) if p[8] else None,
            "load": p[9],
            "fit": p[10],
            "qwen": p[11],
            "strata": float(p[12]),
            "other": float(p[13]),
            "contended": p[14],
        }

    def series(sc, tree, key):
        return {r: rows[sc][(tree, r)][key] for (t, r) in rows[sc] if t == tree and rows[sc][(t, r)][key] is not None}

    print("| Scenario | base req/s | feat req/s | cur req/s | feat/base ratio of medians | feat/base same-round median (min-max) | cur/base ratio of medians | cur/base same-round median (min-max) | CPU us/req base / feat / cur |")
    print("|---|---:|---:|---:|---:|---|---:|---|---:|---|")
    for sc, label in SCENARIOS:
        if not rows.get(sc):
            continue
        rates = {t: series(sc, t, "rps") for t in TREES}
        cpus = {t: series(sc, t, "cpu") for t in TREES}
        fb = ratio_of_medians(rates["feat"], rates["base"])
        cb = ratio_of_medians(rates["cur"], rates["base"])
        fr = same_round(rates["feat"], rates["base"])
        cr = same_round(rates["cur"], rates["base"])
        cpu_txt = " / ".join(
            "--" if not cpus[t] else f"{st.median(list(cpus[t].values())):.2f}" for t in TREES
        )
        print(
            f"| {label} | {med(list(rates['base'].values()))} | {med(list(rates['feat'].values()))} | "
            f"{med(list(rates['cur'].values()))} | {'--' if fb is None else f'{fb:.3f}'} | {spread(*fr)} | "
            f"{'--' if cb is None else f'{cb:.3f}'} | {spread(*cr)} | {cpu_txt} |"
        )
    print()
    print(
        "req/s medians (min-max) of the rounds; the ratio of the medians and the median (min-max) "
        "of the same-round ratios, labelled. CPU us/req is the server's CPU per request for "
        "h1-keepalive / h1-pipelined / h2c (the /proc/<server pid>/stat CPU over the timed load "
        "divided by h2load's total requests) and the in-process benchmark's CPU per request (both "
        "ends, /proc/self/stat in the window) for h1-absolute / h1-origin-control; HTTP/3 prints "
        "no CPU."
    )
    print()
    print("| Scenario | other ms/s (min-max) | strata ms/s (min-max) | fit-llm active rows | qwen4 active rows | CONTENDED rows base / feat / cur |")
    print("|---|---:|---:|---:|---:|---|")
    for sc, label in SCENARIOS:
        if not rows.get(sc):
            continue
        allv = list(rows[sc].values())
        others = [v["other"] for v in allv]
        stratas = [v["strata"] for v in allv]
        fit = sum(1 for v in allv if v["fit"] == "active")
        qwen = sum(1 for v in allv if v["qwen"] == "active")
        ctxt = []
        for t in TREES:
            tv = [v for (tt, r), v in rows[sc].items() if tt == t]
            ctxt.append(f"{sum(1 for v in tv if v['contended'] == 'yes')}/{len(tv)}")
        print(
            f"| {label} | {min(others):.1f}-{max(others):.1f} | {min(stratas):.1f}-{max(stratas):.1f} | "
            f"{fit}/{len(allv)} | {qwen}/{len(allv)} | {' / '.join(ctxt)} |"
        )
    print()
    print(
        "CONTENDED is the fixed rule (fit-llm active, or qwen4 active and strata over 2% of a core, "
        "or another process over 50 ms/s); other-ms/s is every process alive across the row except "
        "the benchmark/load processes and the harness shell (it includes the strata processes as "
        "in T40); strata-ms/s is the strata processes alone. Rows stay, labels kept."
    )
    h3 = rows.get("h3")
    if h3:
        print()
        print("| HTTP/3 | datagrams out/req base / feat / cur | datagrams in/req base / feat / cur |")
        print("|---|---:|---:|")
        outp = [
            "--"
            if not series("h3", t, "dgo")
            else f"{st.median(list(series('h3', t, 'dgo').values())):.2f}"
            for t in TREES
        ]
        inp = [
            "--"
            if not series("h3", t, "dgi")
            else f"{st.median(list(series('h3', t, 'dgi').values())):.2f}"
            for t in TREES
        ]
        print(f"| quic-bench h3 | {' / '.join(outp)} | {' / '.join(inp)} |")


if __name__ == "__main__":
    main()
