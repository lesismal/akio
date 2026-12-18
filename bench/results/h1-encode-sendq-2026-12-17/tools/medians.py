#!/usr/bin/env python3
"""Medians of the M15-T54 A/B comparison (base vs cur across encode_into_send_queue off and on).

    bench/results/h1-encode-sendq-2026-12-17/tools/medians.py raw/rows.tsv
"""
import collections
import statistics as st
import sys

PAIRS = [
    ("inproc-plain", "In-proc 16-req pipeline (`encode_plain`)"),
    ("inproc-hdr", "In-proc 16-req pipeline (`Response::encode` + header)"),
    ("epoll-ka", "Loopback epoll keep-alive (`-c 256`, `/plaintext`)"),
    ("epoll-pipe", "Loopback epoll pipelined (`-c 256 -m 16`, `/plaintext`)"),
    ("ws-pipe", "Loopback work-stealing pipelined (`-c 256 -m 16`, `/plaintext`)"),
    ("uring-pipe", "Loopback io_uring pipelined (`-c 256 -m 16`, `/plaintext`)"),
    ("epoll-hdr", "Loopback epoll pipelined (`-c 256 -m 16`, `/hdr`)"),
]
SCENARIOS = [
    (f"{p}-{m}", f"{lbl} ({m})")
    for p, lbl in PAIRS
    for m in ("off", "on")
]
TREES = ("base", "cur")


def med(vals, digits=0):
    if not vals:
        return "--"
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
        return "--"
    return f"{st.median(rs):.3f} ({min(rs):.3f}-{max(rs):.3f})"


def main():
    rows = collections.defaultdict(dict)  # scenario -> (tree, round) -> dict
    with open(sys.argv[1]) as f:
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) != 19 or p[0] == "round":
                continue
            sc, tree, r = p[4], p[3], int(p[0])
            rows[sc][(tree, r)] = {
                "rps": float(p[5]),
                "ns": float(p[6]),
                "cpu": float(p[7]) if p[7] else None,
                "load": p[8],
                "q0": p[9],
                "q1": p[10],
                "f0": p[11],
                "f1": p[12],
                "w0": p[13],
                "w1": p[14],
                "strata": float(p[15]),
                "other": float(p[16]),
                "contended": p[17],
                "lost": p[18],
            }

    def series(sc, tree, key):
        return {
            r: rows[sc][(tree, r)][key]
            for (t, r) in rows[sc]
            if t == tree and rows[sc][(t, r)][key] is not None
        }

    print("### Table 1: `cur` vs `base` (`off` and `on`)")
    print()
    print("| Scenario | base req/s | cur req/s | cur/base ratio of medians | cur/base same-round median (min-max) | base ns/req | cur ns/req | CPU us/req base / cur |")
    print("|---|---:|---:|---:|---|---:|---:|---|")
    for sc, label in SCENARIOS:
        if not rows.get(sc):
            continue
        rb = series(sc, "base", "rps")
        rc = series(sc, "cur", "rps")
        nb = series(sc, "base", "ns")
        nc = series(sc, "cur", "ns")
        cb = series(sc, "base", "cpu")
        cc = series(sc, "cur", "cpu")
        rom = ratio_of_medians(rc, rb)
        cpu_txt = " / ".join(
            "--" if not c else f"{st.median(list(c.values())):.3f}" for c in (cb, cc)
        )
        print(
            f"| {label} | {med(list(rb.values()))} | {med(list(rc.values()))} | "
            f"{'--' if rom is None else f'{rom:.3f}'} | {same_round(rc, rb)} | "
            f"{med(list(nb.values()), 1)} | {med(list(nc.values()), 1)} | {cpu_txt} |"
        )

    print()
    print("### Table 2: `encode_into_send_queue` `on` vs `off` (within each tree)")
    print()
    print("| Workload | base on/off (medians) | base on/off (same-round) | cur on/off (medians) | cur on/off (same-round) | CPU us/req base off->on | CPU us/req cur off->on |")
    print("|---|---:|---|---:|---|---|---|")
    for p, lbl in PAIRS:
        s_off, s_on = f"{p}-off", f"{p}-on"
        if not rows.get(s_off) or not rows.get(s_on):
            continue
        b_off, b_on = series(s_off, "base", "rps"), series(s_on, "base", "rps")
        c_off, c_on = series(s_off, "cur", "rps"), series(s_on, "cur", "rps")
        b_rom, c_rom = ratio_of_medians(b_on, b_off), ratio_of_medians(c_on, c_off)

        def cpu_pair(sc0, sc1, tree):
            u0, u1 = series(sc0, tree, "cpu"), series(sc1, tree, "cpu")
            if not u0 or not u1:
                return "--"
            return f"{st.median(list(u0.values())):.3f} -> {st.median(list(u1.values())):.3f}"

        print(
            f"| {lbl} | {'--' if b_rom is None else f'{b_rom:.3f}'} | {same_round(b_on, b_off)} | "
            f"{'--' if c_rom is None else f'{c_rom:.3f}'} | {same_round(c_on, c_off)} | "
            f"{cpu_pair(s_off, s_on, 'base')} | {cpu_pair(s_off, s_on, 'cur')} |"
        )

    print()
    print("### Table 3: Per-row hygiene (`quiet.sh` / services / contention)")
    print()
    print("| Scenario | rows base / cur | other ms/s (min-max) | strata ms/s (min-max) | quiet present | fit-llm active | qwen4 active | CONTENDED base / cur | CONTENDED_lost base / cur |")
    print("|---|---|---:|---:|---:|---:|---:|---|---|")
    for sc, label in SCENARIOS:
        if not rows.get(sc):
            continue
        allv = list(rows[sc].values())
        others = [v["other"] for v in allv]
        stratas = [v["strata"] for v in allv]
        quiet = sum(1 for v in allv if v["q0"] == "present" and v["q1"] == "present")
        fit = sum(1 for v in allv if v["f0"] == "active" or v["f1"] == "active")
        qwen = sum(1 for v in allv if v["w0"] == "active" or v["w1"] == "active")

        def per_tree(key):
            return "/".join(
                str(sum(1 for (tt, _), v in rows[sc].items() if tt == t and v[key] == "yes"))
                for t in TREES
            )

        def counts():
            return "/".join(
                str(sum(1 for (tt, _) in rows[sc] if tt == t)) for t in TREES
            )

        print(
            f"| {label} | {counts()} | {min(others):.1f}-{max(others):.1f} | {min(stratas):.1f}-{max(stratas):.1f} | "
            f"{quiet}/{len(allv)} | {fit}/{len(allv)} | {qwen}/{len(allv)} | {per_tree('contended')} | {per_tree('lost')} |"
        )


if __name__ == "__main__":
    main()
