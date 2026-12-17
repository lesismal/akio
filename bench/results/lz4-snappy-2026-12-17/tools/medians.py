#!/usr/bin/env python3
"""Medians and hygiene summary for M15-T48 (LZ4 and Snappy codecs).

Usage:
    bench/results/lz4-snappy-2026-12-17/tools/medians.py raw/rows.tsv
"""
import collections
import statistics as st
import sys

FILES = [
    ("kafka-16k.json", "Kafka 16 KiB"),
    ("kafka-64k.json", "Kafka 64 KiB"),
    ("kafka-1m.json", "Kafka 1 MiB"),
    ("silesia.tar", "Silesia (212 MB)"),
]

LZ4_CODECS = [
    ("lz4-frame", "LZ4 frame (64 KiB independent, header checksum only; Kafka)"),
    ("lz4-block", "LZ4 raw block (Pulsar)"),
]
LZ4_TOOLS = ("base", "akio", "liblz4", "lz4_flex")

SNAPPY_CODECS = [
    ("snappy-raw", "Snappy raw (Pulsar)"),
    ("snappy-xerial", "Snappy xerial 32 KiB framing (Kafka)"),
]
SNAPPY_TOOLS = ("base", "akio", "snap")


def med_range(vals, digits=1):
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


def fmt_ratio(ratio, sr):
    if ratio is None:
        return "--"
    m, lo, hi = sr
    if m is None:
        return f"{ratio:.3f}"
    return f"{ratio:.3f} ({m:.3f}, {lo:.3f}-{hi:.3f})"


def main():
    # rows[(codec, file, op, tool)][round] = dict
    cells = collections.defaultdict(dict)
    by_cf = collections.defaultdict(list)
    for line in open(sys.argv[1]):
        p = line.rstrip("\n").split("\t")
        if len(p) != 25 or p[0] == "round":
            continue
        r = int(p[0])
        f, codec, op, tool = p[3], p[4], p[5], p[6]
        row = {
            "round": r,
            "rate": float(p[7]),
            "cpu": float(p[8]),
            "units": int(p[9]),
            "raw": int(p[10]),
            "comp": int(p[11]),
            "ratio": float(p[12]),
            "errors": int(p[13]),
            "q0": p[15],
            "q1": p[16],
            "f0": p[17],
            "f1": p[18],
            "w0": p[19],
            "w1": p[20],
            "strata": float(p[21]),
            "other": float(p[22]),
            "contended": p[23],
            "lost": p[24],
        }
        cells[(codec, f, op, tool)][r] = row
        by_cf[(codec, f)].append(row)

    def clean(codec, f, op, tool):
        return {
            r: v
            for r, v in cells[(codec, f, op, tool)].items()
            if v["contended"] != "yes" and v["lost"] != "yes"
        }

    def series(codec, f, op, tool, key="rate"):
        return {r: v[key] for r, v in clean(codec, f, op, tool).items()}

    def comp_info(codec, f, tool):
        d = cells[(codec, f, "enc", tool)]
        if not d:
            return "--"
        v = next(iter(d.values()))
        return f"{v['comp']:,} ({v['ratio']:.3f})"

    # LZ4 tables
    for codec, title in LZ4_CODECS:
        print(f"### {title}")
        print()
        print("| Corpus | raw B | size (ratio) akio / liblz4 / lz4_flex | enc n (base/akio/c/flex) | enc base MB/s | enc akio MB/s | enc liblz4 MB/s | enc lz4_flex MB/s | enc akio/base | enc akio/liblz4 | enc akio/lz4_flex | CPU us/MB base / akio / c / flex |")
        print("|---|---:|---|---|---:|---:|---:|---:|---|---|---|---:|")
        for f, label in FILES:
            raw_b = next(iter(cells[(codec, f, "enc", "akio")].values()), {}).get("raw", 0)
            sizes = " / ".join(comp_info(codec, f, t) for t in ("akio", "liblz4", "lz4_flex"))
            rates = {t: series(codec, f, "enc", t) for t in LZ4_TOOLS}
            cpus = {t: series(codec, f, "enc", t, "cpu") for t in LZ4_TOOLS}
            ns = "/".join(str(len(rates[t])) for t in LZ4_TOOLS)
            rm = [med_range(list(rates[t].values())) if rates[t] else "--" for t in LZ4_TOOLS]
            ab = fmt_ratio(ratio_of_medians(rates["akio"], rates["base"]), same_round(rates["akio"], rates["base"]))
            ac = fmt_ratio(ratio_of_medians(rates["akio"], rates["liblz4"]), same_round(rates["akio"], rates["liblz4"]))
            af = fmt_ratio(ratio_of_medians(rates["akio"], rates["lz4_flex"]), same_round(rates["akio"], rates["lz4_flex"]))
            cpu_s = " / ".join(f"{st.median(list(cpus[t].values())):.1f}" if cpus[t] else "--" for t in LZ4_TOOLS)
            print(f"| {label} | {raw_b:,} | {sizes} | {ns} | {rm[0]} | {rm[1]} | {rm[2]} | {rm[3]} | {ab} | {ac} | {af} | {cpu_s} |")
        print()
        print("| Corpus | dec n (base/akio/own/c/flex) | dec base MB/s | dec akio (ref) MB/s | dec akio (own) MB/s | dec liblz4 MB/s | dec lz4_flex MB/s | dec akio/base | dec akio/liblz4 | dec akio/lz4_flex | CPU us/MB base / akio / c / flex |")
        print("|---|---|---|---|---:|---:|---:|---|---|---|---:|")
        for f, label in FILES:
            r_base = series(codec, f, "dec-ref", "base")
            r_akio = series(codec, f, "dec-ref", "akio")
            r_own = series(codec, f, "dec-own", "akio")
            r_c = series(codec, f, "dec-ref", "liblz4")
            r_flex = series(codec, f, "dec-ref", "lz4_flex")
            c_base = series(codec, f, "dec-ref", "base", "cpu")
            c_akio = series(codec, f, "dec-ref", "akio", "cpu")
            c_c = series(codec, f, "dec-ref", "liblz4", "cpu")
            c_flex = series(codec, f, "dec-ref", "lz4_flex", "cpu")
            ns = "/".join(str(len(x)) for x in (r_base, r_akio, r_own, r_c, r_flex))
            cols = [med_range(list(x.values())) if x else "--" for x in (r_base, r_akio, r_own, r_c, r_flex)]
            ab = fmt_ratio(ratio_of_medians(r_akio, r_base), same_round(r_akio, r_base))
            ac = fmt_ratio(ratio_of_medians(r_akio, r_c), same_round(r_akio, r_c))
            af = fmt_ratio(ratio_of_medians(r_akio, r_flex), same_round(r_akio, r_flex))
            cpu_s = " / ".join(f"{st.median(list(x.values())):.1f}" if x else "--" for x in (c_base, c_akio, c_c, c_flex))
            print(f"| {label} | {ns} | {cols[0]} | {cols[1]} | {cols[2]} | {cols[3]} | {cols[4]} | {ab} | {ac} | {af} | {cpu_s} |")
        print()

    # Snappy tables
    for codec, title in SNAPPY_CODECS:
        print(f"### {title}")
        print()
        print("| Corpus | raw B | size (ratio) akio / snap | enc n (base/akio/snap) | enc base MB/s | enc akio MB/s | enc snap MB/s | enc akio/base | enc akio/snap | CPU us/MB base / akio / snap |")
        print("|---|---:|---|---|---:|---:|---:|---|---|---:|")
        for f, label in FILES:
            raw_b = next(iter(cells[(codec, f, "enc", "akio")].values()), {}).get("raw", 0)
            sizes = " / ".join(comp_info(codec, f, t) for t in ("akio", "snap"))
            rates = {t: series(codec, f, "enc", t) for t in SNAPPY_TOOLS}
            cpus = {t: series(codec, f, "enc", t, "cpu") for t in SNAPPY_TOOLS}
            ns = "/".join(str(len(rates[t])) for t in SNAPPY_TOOLS)
            rm = [med_range(list(rates[t].values())) if rates[t] else "--" for t in SNAPPY_TOOLS]
            ab = fmt_ratio(ratio_of_medians(rates["akio"], rates["base"]), same_round(rates["akio"], rates["base"]))
            asnap = fmt_ratio(ratio_of_medians(rates["akio"], rates["snap"]), same_round(rates["akio"], rates["snap"]))
            cpu_s = " / ".join(f"{st.median(list(cpus[t].values())):.1f}" if cpus[t] else "--" for t in SNAPPY_TOOLS)
            print(f"| {label} | {raw_b:,} | {sizes} | {ns} | {rm[0]} | {rm[1]} | {rm[2]} | {ab} | {asnap} | {cpu_s} |")
        print()
        print("| Corpus | dec n (base/akio/own/snap) | dec base MB/s | dec akio (ref) MB/s | dec akio (own) MB/s | dec snap MB/s | dec akio/base | dec akio/snap | CPU us/MB base / akio / snap |")
        print("|---|---|---|---|---:|---:|---|---|---:|")
        for f, label in FILES:
            r_base = series(codec, f, "dec-ref", "base")
            r_akio = series(codec, f, "dec-ref", "akio")
            r_own = series(codec, f, "dec-own", "akio")
            r_snap = series(codec, f, "dec-ref", "snap")
            c_base = series(codec, f, "dec-ref", "base", "cpu")
            c_akio = series(codec, f, "dec-ref", "akio", "cpu")
            c_snap = series(codec, f, "dec-ref", "snap", "cpu")
            ns = "/".join(str(len(x)) for x in (r_base, r_akio, r_own, r_snap))
            cols = [med_range(list(x.values())) if x else "--" for x in (r_base, r_akio, r_own, r_snap)]
            ab = fmt_ratio(ratio_of_medians(r_akio, r_base), same_round(r_akio, r_base))
            asnap = fmt_ratio(ratio_of_medians(r_akio, r_snap), same_round(r_akio, r_snap))
            cpu_s = " / ".join(f"{st.median(list(x.values())):.1f}" if x else "--" for x in (c_base, c_akio, c_snap))
            print(f"| {label} | {ns} | {cols[0]} | {cols[1]} | {cols[2]} | {cols[3]} | {ab} | {asnap} | {cpu_s} |")
        print()

    # Hygiene table
    print("### Hygiene")
    print()
    print("| Codec | Corpus | rows | other ms/s (min-max) | strata ms/s (min-max) | quiet present | fit-llm active | qwen4 active | CONTENDED | CONTENDED_lost | errors |")
    print("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for codec, _ in LZ4_CODECS + SNAPPY_CODECS:
        for f, label in FILES:
            allv = by_cf.get((codec, f), [])
            if not allv:
                continue
            others = [v["other"] for v in allv]
            stratas = [v["strata"] for v in allv]
            quiet = sum(1 for v in allv if v["q0"] == "present" and v["q1"] == "present")
            fit = sum(1 for v in allv if v["f0"] == "active" or v["f1"] == "active")
            qwen = sum(1 for v in allv if v["w0"] == "active" or v["w1"] == "active")
            cont = sum(1 for v in allv if v["contended"] == "yes")
            lost = sum(1 for v in allv if v["lost"] == "yes")
            errs = sum(v["errors"] for v in allv)
            print(
                f"| {codec} | {label} | {len(allv)} | {min(others):.1f}-{max(others):.1f} | "
                f"{min(stratas):.1f}-{max(stratas):.1f} | {quiet}/{len(allv)} | {fit}/{len(allv)} | "
                f"{qwen}/{len(allv)} | {cont} | {lost} | {errs} |"
            )

    low = []
    for (codec, f, op, tool), d in sorted(cells.items()):
        c = clean(codec, f, op, tool)
        if len(c) < 2:
            low.append(f"{codec} {f} {op} {tool}: n={len(c)}/{len(d)}")
    if low:
        print()
        print("WARN clean rows below 2 per cell:")
        for w in low:
            print(f"- {w}")


if __name__ == "__main__":
    main()
