#!/usr/bin/env python3
"""Medians of the M15-T40 comparison: the TCP accept rate and HTTP/1.1 short connections on the
tree before A232 (base), the A232 commit (feat) and the current tree (cur); hooks and deadline
against the same tree's plain run; and the memory per connection at 100,000 idle connections.

    bench/results/conn-hooks-2026-12-16/tools/medians.py raw/rows.tsv raw/mem.tsv

rows.tsv: `scenario<TAB>tree<TAB>round<TAB>rate<TAB>cpu-us/conn<TAB>accepted<TAB>closed<TAB>
connect-errors<TAB>conntrack-full-table-lines`; mem.tsv: `tree<TAB>mode<TAB>round<TAB>conns<TAB>
rss-before KiB<TAB>rss-after KiB<TAB>per-connection bytes<TAB>conntrack-full-table-lines`.
Medians with (min-max) over the rounds; the ratio of the medians (median of one side over the
median of the other) and the median (min-max) of the same-round ratios, both labelled in every
table.
"""
import collections
import statistics as st
import sys


def med(vals):
    return f"{st.median(vals):,.0f} ({min(vals):,.0f}-{max(vals):,.0f})"


def spread(ratio, lo, hi):
    if ratio is None:
        return "--"
    return f"{ratio:.3f} ({lo:.3f}-{hi:.3f})"


def ratio_of_medians(num, den):
    """The ratio of the two sides' medians: median(num.values()) / median(den.values()).

    Both sides are round -> value maps. (st.median on a dict takes the median of its keys, which
    made every ratio read 1.000 when the rounds were 1..7; take the values.)
    """
    n = st.median(list(num.values()))
    d = st.median(list(den.values()))
    return None if not d else n / d


def same_round(num, den):
    rs = [num[r] / den[r] for r in num if r in den and den[r]]
    if not rs:
        return None, None, None
    return st.median(rs), min(rs), max(rs)


def main():
    rows = collections.defaultdict(dict)  # scenario -> (tree, round) -> (rate, cpu, acc, closed, err)
    for line in open(sys.argv[1]):
        p = line.rstrip("\n").split("\t")
        if len(p) != 9 or p[0] == "scenario":
            continue
        sc, tree, r = p[0], p[1], int(p[2])
        rows[sc][(tree, r)] = (
            float(p[3]),
            float(p[4]),
            int(p[5]),
            int(p[6]),
            int(p[7]),
            int(p[8]),
        )

    def series(sc, tree, idx):
        return {r: rows[sc][(tree, r)][idx] for (t, r) in rows[sc] if t == tree}

    print("| Load | base conns/s | feat conns/s | cur conns/s | feat/base ratio of medians | feat/base same-round median (min-max) | cur/base ratio of medians | cur/base same-round median (min-max) | CPU us/conn base / feat / cur | connect errors base / feat / cur |")
    print("|---|---:|---:|---:|---:|---|---:|---|---:|---|")
    for kind in ("churn", "http"):
        sc = f"{kind}-plain"
        if not rows.get(sc):
            continue
        rates = {t: series(sc, t, 0) for t in ("base", "feat", "cur")}
        cpus = {t: series(sc, t, 1) for t in ("base", "feat", "cur")}
        errs = {t: sum(v[4] for (tt, r), v in rows[sc].items() if tt == t) for t in ("base", "feat", "cur")}
        fb = ratio_of_medians(rates["feat"], rates["base"])
        cb = ratio_of_medians(rates["cur"], rates["base"])
        fr = same_round(rates["feat"], rates["base"])
        cr = same_round(rates["cur"], rates["base"])
        label = "TCP churn" if kind == "churn" else "HTTP/1.1 short"
        print(
            f"| {label} | {med(list(rates['base'].values()))} | {med(list(rates['feat'].values()))} | "
            f"{med(list(rates['cur'].values()))} | {'--' if fb is None else f'{fb:.3f}'} | {spread(*fr)} | "
            f"{'--' if cb is None else f'{cb:.3f}'} | {spread(*cr)} | "
            f"{st.median(list(cpus['base'].values())):.2f} / {st.median(list(cpus['feat'].values())):.2f} / "
            f"{st.median(list(cpus['cur'].values())):.2f} | "
            f"{errs['base']:,} / {errs['feat']:,} / {errs['cur']:,} |"
        )
    print()
    print("| Load | tree | plain conns/s | hooks conns/s | hooks/plain ratio of medians | hooks/plain same-round median (min-max) | deadline conns/s | deadline/plain ratio of medians | deadline/plain same-round median (min-max) | CPU us/conn plain / hooks / deadline |")
    print("|---|---|---:|---:|---:|---|---:|---:|---|---:|")
    for kind in ("churn", "http"):
        plain_sc = f"{kind}-plain"
        for tree in ("feat", "cur"):
            hooks_sc = f"{kind}-hooks"
            deadline_sc = f"{kind}-deadline"
            if not rows.get(hooks_sc) or not rows.get(deadline_sc):
                continue
            plain = series(plain_sc, tree, 0)
            hooks = series(hooks_sc, tree, 0)
            deadline = series(deadline_sc, tree, 0)
            if not plain or not hooks or not deadline:
                continue
            pc = series(plain_sc, tree, 1)
            hc = series(hooks_sc, tree, 1)
            dc = series(deadline_sc, tree, 1)
            hr, dr = same_round(hooks, plain), same_round(deadline, plain)
            hm, dm = ratio_of_medians(hooks, plain), ratio_of_medians(deadline, plain)
            label = "TCP churn" if kind == "churn" else "HTTP/1.1 short"
            print(
                f"| {label} | {tree} | {med(list(plain.values()))} | {med(list(hooks.values()))} | "
                f"{'--' if hm is None else f'{hm:.3f}'} | {spread(*hr)} | {med(list(deadline.values()))} | "
                f"{'--' if dm is None else f'{dm:.3f}'} | {spread(*dr)} | "
                f"{st.median(list(pc.values())):.2f} / {st.median(list(hc.values())):.2f} / "
                f"{st.median(list(dc.values())):.2f} |"
            )
    print()

    plain_rows = [v for sc in ("churn-plain", "http-plain") for v in rows.get(sc, {}).values()]
    hook_rows = [
        v
        for sc in ("churn-hooks", "churn-deadline", "http-hooks", "http-deadline")
        for v in rows.get(sc, {}).values()
    ]
    if hook_rows:
        plain_ok = all(v[2] == 0 and v[3] == 0 for v in plain_rows)
        hooks_ok = all(v[2] == v[3] and v[2] > 0 for v in hook_rows)
        all_rows = plain_rows + hook_rows
        print(
            f"on_accept / on_close: plain has no hooks (counts 0: {'yes' if plain_ok else 'NO'}); "
            f"every hooks/deadline row has closed = accepted > 0 (on_close once per connection): "
            f"{'yes' if hooks_ok else 'NO'}; accepted in the hooks rows: "
            f"{sum(v[2] for v in hook_rows):,}; connect errors: "
            f"{sum(v[4] for v in all_rows):,}; conntrack table-full kernel lines during the "
            f"timed runs: {sum(v[5] for v in all_rows):,}."
        )
        print()

    mem = collections.defaultdict(dict)  # (tree, mode) -> round -> (conns, before, after, per)
    for line in open(sys.argv[2]):
        p = line.rstrip("\n").split("\t")
        if len(p) != 8 or p[0] == "tree":
            continue
        tree, mode, r = p[0], p[1], int(p[2])
        mem[(tree, mode)][r] = (int(p[3]), int(p[4]), int(p[5]), int(p[6]), int(p[7]))
    if mem:
        print("| Tree | Mode | connections | VmRSS before MiB | VmRSS after MiB | per connection B | over plain B |")
        print("|---|---|---:|---:|---:|---:|---:|")
        plain_per = {}
        for tree in ("base", "feat", "cur"):
            if not mem.get((tree, "plain")):
                continue
            vals = list(mem[(tree, "plain")].values())
            plain_per[tree] = st.median([v[3] for v in vals])
        for tree in ("base", "feat", "cur"):
            for mode in ("plain", "hooks", "deadline"):
                vals = mem.get((tree, mode))
                if not vals:
                    continue
                vv = list(vals.values())
                per = [v[3] for v in vv]
                over = "--"
                if mode != "plain" and tree in plain_per:
                    over = f"{st.median(per) - plain_per[tree]:+.0f}"
                print(
                    f"| {tree} | {mode} | {st.median([v[0] for v in vv]):,.0f} | "
                    f"{st.median([v[1] for v in vv]) / 1024:,.1f} | "
                    f"{st.median([v[2] for v in vv]) / 1024:,.1f} | {med(per)} | {over} |"
                )
        mem_ctfull = sum(v[4] for vals in mem.values() for v in vals.values())
        print()
        print(
            f"connect errors in the memory measurements: not counted (mem-client retries); "
            f"conntrack table-full kernel lines during the memory measurements: {mem_ctfull:,}."
        )


if __name__ == "__main__":
    main()
