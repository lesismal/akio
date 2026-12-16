#!/usr/bin/env python3
"""Medians of the M15-T50 comparison: one job of an instance pool stopped alone (ADR-218), base
(the tree before the batch), feat (the batch tip) and cur (the branch tree), and the new-API
rows that only feat and cur can build.

    bench/results/wasm-jobhandle-2026-12-17/tools/medians.py raw/rows.tsv

rows.tsv: `round<TAB>host<TAB>commit<TAB>tree<TAB>scenario<TAB>rate<TAB>cpu_us<TAB>
server_cpu_us<TAB>load_cpu_us<TAB>units<TAB>errors<TAB>load1<TAB>quiet_before<TAB>
quiet_after<TAB>fit_before<TAB>fit_after<TAB>qwen_before<TAB>qwen_after<TAB>strata_ms_s<TAB>
other_ms_s<TAB>contended<TAB>contended_lost<TAB>extras`. Medians with (min-max) over the clean
rows: CONTENDED and CONTENDED_lost rows stay in raw with their labels and are excluded from the
medians and the ratios; n is the clean rows per cell. The ratio of the medians and the median
(min-max) of the same-round ratios, both labelled; the per-row quiet/load/CPU hygiene and the
CONTENDED / CONTENDED_lost counts.
"""
import collections
import statistics as st
import sys

# (name, label, runs_on)
SCENARIOS = [
    ("pool", "fit headers through a 1-instance pool (calls/s)", "bfc"),
    ("pool-busy", "fit headers, 8 in flight, 1 instance (calls/s)", "bfc"),
    ("accept", "accept path, one held instance (accepts/s)", "bfc"),
    ("queue-hold", "accept + held JobHandles (accepts/s)", "fc"),
    ("stop-run", "running job interrupted beside a witness (stops/s)", "fc"),
    ("stop-queue", "queued jobs withdrawn from the back (withdrawals/s)", "fc"),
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


def main():
    rows = collections.defaultdict(dict)  # scenario -> (tree, round) -> dict
    for line in open(sys.argv[1]):
        p = line.rstrip("\n").split("\t")
        if len(p) != 23 or p[0] == "round":
            continue
        sc, tree, r = p[4], p[3], int(p[0])
        rows[sc][(tree, r)] = {
            "rate": float(p[5]),
            "cpu": float(p[6]),
            "srv": float(p[7]),
            "load": float(p[8]),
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
        """The rows of a cell that count: not CONTENDED and not CONTENDED_lost."""
        return {
            r: v
            for (t, r), v in rows[sc].items()
            if t == tree and v["contended"] != "yes" and v["lost"] != "yes"
        }

    def series(sc, tree, key):
        return {r: v[key] for r, v in clean(sc, tree).items()}

    print("| Scenario | n (base/feat/cur) | base | feat | cur | feat/base ratio of medians | feat/base same-round median (min-max) | cur/base ratio of medians | cur/base same-round median (min-max) | CPU us/unit base / feat / cur |")
    print("|---|---:|---:|---:|---:|---:|---|---:|---|---:|---|")
    for sc, label, runs_on in SCENARIOS:
        if runs_on != "bfc" or not rows.get(sc):
            continue
        rates = {t: series(sc, t, "rate") for t in TREES}
        cpus = {t: series(sc, t, "cpu") for t in TREES}
        fb = ratio_of_medians(rates["feat"], rates["base"])
        cb = ratio_of_medians(rates["cur"], rates["base"])
        fr = same_round(rates["feat"], rates["base"])
        cr = same_round(rates["cur"], rates["base"])
        ns = "/".join(str(len(rates[t])) for t in TREES)
        rt = [
            "--" if not rates[t] else med(list(rates[t].values()))
            for t in TREES
        ]
        cpu_txt = " / ".join(
            "--" if not cpus[t] else f"{st.median(list(cpus[t].values())):.2f}" for t in TREES
        )
        print(
            f"| {label} | {ns} | {rt[0]} | {rt[1]} | {rt[2]} | "
            f"{'--' if fb is None else f'{fb:.3f}'} | {spread(*fr)} | "
            f"{'--' if cb is None else f'{cb:.3f}'} | {spread(*cr)} | {cpu_txt} |"
        )
    print()
    print("| Scenario (new API; feat/cur only) | n (feat/cur) | feat | cur | cur/feat ratio of medians | cur/feat same-round median (min-max) | CPU us/unit feat / cur |")
    print("|---|---:|---:|---:|---:|---|---:|---|")
    for sc, label, runs_on in SCENARIOS:
        if runs_on != "fc" or not rows.get(sc):
            continue
        rates = {t: series(sc, t, "rate") for t in ("feat", "cur")}
        cpus = {t: series(sc, t, "cpu") for t in ("feat", "cur")}
        cf = ratio_of_medians(rates["cur"], rates["feat"])
        cr = same_round(rates["cur"], rates["feat"])
        ns = "/".join(str(len(rates[t])) for t in ("feat", "cur"))
        rt = [
            "--" if not rates[t] else med(list(rates[t].values()))
            for t in ("feat", "cur")
        ]
        cpu_txt = " / ".join(
            "--" if not cpus[t] else f"{st.median(list(cpus[t].values())):.2f}" for t in ("feat", "cur")
        )
        print(
            f"| {label} | {ns} | {rt[0]} | {rt[1]} | "
            f"{'--' if cf is None else f'{cf:.3f}'} | {spread(*cr)} | {cpu_txt} |"
        )
    print()
    print(
        "Rates and CPU us/unit use only the clean rows: CONTENDED and CONTENDED_lost rows stay in "
        "raw with their labels and are excluded; n is the clean rows per cell. Rates are units/s: "
        "fit headers calls (pool, pool-busy), accepts (accept, queue-hold), stops (stop-run), queued "
        "withdrawals (stop-queue). CPU us/unit is this process's CPU (all its threads, "
        "/proc/self/task) per unit. The base-compatible rows (pool, pool-busy, accept) run "
        "base/feat/cur; the new-API rows (queue-hold, stop-run, stop-queue: JobHandle, "
        "JobError::Interrupted, PoolStats::withdrawn) are feat/cur only and have no base "
        "counterpart. The counting allocator is installed in every mode. pool, pool-busy and "
        "stop-run are 2 s windows; accept, queue-hold and stop-queue are count rows (N accepted "
        "jobs / M withdrawals); the accept and queue-hold jobs do not run while the witness holds "
        "the instance (the teardown after the release may run some; the report notes it). A row "
        "that failed after 3 attempts is in raw/failed.txt and absent here."
    )
    def extra_dict(v):
        d = {}
        for tok in v["extras"].split():
            if "=" in tok:
                k, val = tok.split("=", 1)
                d[k] = val
        return d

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

    print()
    print("| Scenario | n (base/feat/cur or feat/cur) | bytes/job base/feat/cur | allocs/job base/feat/cur | handle size (B) |")
    print("|---|---:|---|---|---:|")
    for sc in ("accept", "queue-hold"):
        if not rows.get(sc):
            continue
        trees = TREES if sc == "accept" else ("feat", "cur")
        n = "/".join(str(len(clean(sc, t))) for t in trees)
        b = " / ".join(
            "--" if not (s := extra_series(sc, t, "bytes-per-job")) else f"{st.median(list(s.values())):.1f}"
            for t in trees
        )
        a = " / ".join(
            "--" if not (s := extra_series(sc, t, "allocs-per-job")) else f"{st.median(list(s.values())):.2f}"
            for t in trees
        )
        hs = extra_series(sc, trees[0], "handle-size")
        hs_txt = f"{next(iter(hs.values())):.0f}" if hs else "--"
        label = next(l for s, l, _ in SCENARIOS if s == sc)
        print(f"| {label} | {n} | {b} | {a} | {hs_txt} |")
    print()
    print("| Scenario | n (feat/cur) | stop p50 us feat/cur | stop p99 us feat/cur | stop max us feat/cur | queue / interrupted |")
    print("|---|---:|---|---|---|---|")
    for sc in ("stop-run", "stop-queue"):
        if not rows.get(sc):
            continue
        trees = ("feat", "cur")
        n = "/".join(str(len(clean(sc, t))) for t in trees)
        cols = []
        for key in ("stop-p50-us", "stop-p99-us", "stop-max-us"):
            cols.append(" / ".join(
                "--" if not (s := extra_series(sc, t, key)) else f"{st.median(list(s.values())):.2f}"
                for t in trees
            ))
        if sc == "stop-queue":
            qs = extra_series(sc, "feat", "queue")
            ins = extra_series(sc, "feat", "interrupted")
            qi = f"{next(iter(qs.values())):.0f}/{next(iter(ins.values())):.0f}" if qs and ins else "--"
        else:
            qi = "--"
        label = next(l for s, l, _ in SCENARIOS if s == sc)
        print(f"| {label} | {n} | {cols[0]} | {cols[1]} | {cols[2]} | {qi} |")
    print()
    print("| Scenario | rows (base/feat/cur) | other ms/s (min-max) | strata ms/s (min-max) | quiet present | fit-llm active | qwen4 active | CONTENDED rows (base/feat/cur) | CONTENDED_lost rows (base/feat/cur) | errors |")
    print("|---|---|---:|---:|---:|---:|---:|---|---|---|")
    for sc, label, runs_on in SCENARIOS:
        if not rows.get(sc):
            continue
        allv = list(rows[sc].values())
        others = [v["other"] for v in allv]
        stratas = [v["strata"] for v in allv]
        quiet = sum(1 for v in allv if v["q0"] == "present" and v["q1"] == "present")
        fit = sum(1 for v in allv if v["f0"] == "active" or v["f1"] == "active")
        qwen = sum(1 for v in allv if v["w0"] == "active" or v["w1"] == "active")
        errs = sum(v["errors"] for v in allv)

        def per_tree(kind):
            out = []
            for t in TREES:
                tv = [v for (tt, r), v in rows[sc].items() if tt == t]
                if not tv:
                    out.append("-")
                elif kind == "rows":
                    out.append(str(len(tv)))
                else:
                    out.append(str(sum(1 for v in tv if v[kind] == "yes")))
            return "/".join(out)

        print(
            f"| {label} | {per_tree('rows')} | {min(others):.1f}-{max(others):.1f} | "
            f"{min(stratas):.1f}-{max(stratas):.1f} | {quiet}/{len(allv)} | {fit}/{len(allv)} | "
            f"{qwen}/{len(allv)} | {per_tree('contended')} | {per_tree('lost')} | {errs} |"
        )
    print()
    print(
        "CONTENDED is the fixed rule (fit-llm active, or qwen4 active and strata over 2% of a core, "
        "or another process over 50 ms/s); other-ms/s is every process alive across the row except "
        "the bench process (the pool's threads are in it) and the harness shell (it includes the same "
        "strata processes as in T40); strata-ms/s is the strata processes alone (a negative value means "
        "the strata process set changed during the row). CONTENDED_lost marks a row whose quiet "
        "window was not held. Rows stay in raw with their labels; CONTENDED and CONTENDED_lost "
        "rows are excluded from the medians and ratios, and n per cell is the clean rows."
    )
    low = []
    for sc, label, runs_on in SCENARIOS:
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
        print("WARN clean rows below 2 per cell (rerun the full window if this persists):")
        for w in low:
            print(f"- {w}")
    if any(sc in rows for sc in ("pool", "accept", "stop-run")):
        print()
        print("Settings from the first row of each scenario (extras):")
        for sc, label, _ in SCENARIOS:
            if not rows.get(sc):
                continue
            first = sorted(rows[sc].items(), key=lambda kv: (kv[0][1], kv[0][0]))[0][1]
            print(f"- {label}: {first['extras']}")


if __name__ == "__main__":
    main()
