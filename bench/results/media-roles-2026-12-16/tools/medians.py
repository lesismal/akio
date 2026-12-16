#!/usr/bin/env python3
"""Medians of the M15-T44 comparison: akio-media's streaming roles, base (the tree before the
batch), feat (the batch tip) and cur (the branch tree), and the new-API rows that only feat and
cur can build.

    bench/results/media-roles-2026-12-16/tools/medians.py raw/rows.tsv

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
    ("rtmp-fanout", "RTMP fan-out, 100 players (delivered packets/s)", "bfc"),
    ("rtmp-push", "RTMP push send rate (messages/s in the server hub)", "bfc"),
    ("srt-push", "SRT push (SRT packets sent/s)", "bfc"),
    ("hls-root", "HLS playlist+segment requests/s (root, ts)", "bfc"),
    ("rtsp-request", "RTSP DESCRIBE requests/s (default config)", "bfc"),
    ("rtmp-start", "RTMP publish starts/s (start deadline armed)", "bfc"),
    ("whep-offer", "WHEP offers/s (publisher live)", "bfc"),
    ("hls-prefix", "HLS playlist+segment requests/s (/hls, ts+fmp4)", "fc"),
    ("whep-wait", "WHEP offers/s (play_wait, publisher after 1.5 s)", "fc"),
    ("rtsp-hook", "RTSP DESCRIBE requests/s (on_request set)", "fc"),
    ("rtmps-push", "RTMPS push over TLS (messages/s, CPU both ends)", "fc"),
    ("mp4-probe", "MP4 probe (probes/s, CPU in-process)", "fc"),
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
        "delivered packets (fan-out), messages the server hub received (RTMP push), SRT packets "
        "sent (SRT push), HTTP playlist+segment requests (HLS), RTSP DESCRIBE requests, publish "
        "starts, WHEP 201s, RTMPS messages the server hub received (both ends in one process), MP4 "
        "probes (in one process). CPU us/unit is the server process's CPU for fan-out / HLS / RTSP "
        "/ RTMP start / WHEP, the load process's CPU for RTMP push / SRT push / RTMPS (both ends) "
        "and MP4 (this process's threads). A row that failed after 3 attempts is in raw/failed.txt "
        "and absent here; the feat/cur-only rows have no base counterpart (the new fields do not "
        "exist there)."
    )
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
        "the benchmark server/load processes and the harness shell (it includes the strata "
        "processes as in T40); strata-ms/s is the strata processes alone (a negative value means "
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
    if any(sc in rows for sc in ("rtmp-fanout", "hls-root", "mp4-probe")):
        print()
        print("Settings from the first row of each scenario (extras):")
        for sc, label, _ in SCENARIOS:
            if not rows.get(sc):
                continue
            first = sorted(rows[sc].items(), key=lambda kv: (kv[0][1], kv[0][0]))[0][1]
            print(f"- {label}: {first['extras']}")


if __name__ == "__main__":
    main()
