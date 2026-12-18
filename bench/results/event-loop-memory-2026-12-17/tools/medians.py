#!/usr/bin/env python3
"""Summarise M15-T55 event-loop memory & throughput A/B rows.tsv into GFM tables."""
import csv
import statistics
import sys

LABELS = {
    "uring-idle-16k":  ("io_uring idle 16k conns (RssAnon KiB)", "mem"),
    "epoll-idle-16k":  ("epoll idle 16k conns (RssAnon KiB)", "mem"),
    "uring-async-8k":  ("io_uring async 8k conns /delay/10 (req/s)", "rate"),
    "epoll-async-8k":  ("epoll async 8k conns /delay/10 (req/s)", "rate"),
    "uring-baseline":  ("io_uring baseline GET /plaintext (req/s)", "rate"),
    "epoll-baseline":  ("epoll baseline GET /plaintext (req/s)", "rate"),
    "uring-pipelined": ("io_uring pipelined x16 GET /plaintext (req/s)", "rate"),
    "epoll-pipelined": ("epoll pipelined x16 GET /plaintext (req/s)", "rate"),
    "uring-params":    ("io_uring params GET /users/:uid/posts/:pid (req/s)", "rate"),
    "epoll-params":    ("epoll params GET /users/:uid/posts/:pid (req/s)", "rate"),
    "uring-bulk-64k":  ("io_uring bulk 64 KiB POST /echo (req/s)", "rate"),
    "epoll-bulk-64k":  ("epoll bulk 64 KiB POST /echo (req/s)", "rate"),
}
ORDER = list(LABELS.keys())

def med(vals):
    return statistics.median(vals) if vals else None

def fmt_med_range(vals):
    if not vals:
        return "-"
    return f"{med(vals):,.0f} ({min(vals):,.0f}-{max(vals):,.0f})"

def main(path):
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))

    clean = [r for r in rows if r["contended"] == "no" and r["contended_lost"] == "no"]

    # Table 1: Throughput & server CPU (rate scenarios)
    print("| Scenario | n (base/opt) | base (req/s) | opt (req/s) | opt/base ratio of medians | opt/base same-round median (min-max) | server CPU us/req base / opt |")
    print("|---|---:|---:|---:|---:|---|---|")
    for sc in ORDER:
        label, kind = LABELS[sc]
        if kind != "rate":
            continue
        b = [r for r in clean if r["scenario"] == sc and r["tree"] == "base"]
        o = [r for r in clean if r["scenario"] == sc and r["tree"] == "opt"]
        bv = [float(r["rate"]) for r in b]
        ov = [float(r["rate"]) for r in o]
        bm, om = med(bv), med(ov)
        rom = f"{om / bm:.3f}" if bm and om else "-"
        by_b = {r["round"]: float(r["rate"]) for r in b}
        by_o = {r["round"]: float(r["rate"]) for r in o}
        paired = [by_o[k] / by_b[k] for k in sorted(by_b.keys() & by_o.keys(), key=int)]
        pstr = f"{med(paired):.3f} ({min(paired):.3f}-{max(paired):.3f})" if paired else "-"
        bc = med([float(r["srv_cpu_us"]) for r in b])
        oc = med([float(r["srv_cpu_us"]) for r in o])
        cstr = f"{bc:.2f} / {oc:.2f}" if bc is not None and oc is not None else "-"
        print(f"| {label} | {len(b)}/{len(o)} | {fmt_med_range(bv)} | {fmt_med_range(ov)} | {rom} | {pstr} | {cstr} |")

    print()
    # Table 2: Server anonymous memory (RssAnon KiB) & peak RSS (VmHWM KiB) across all 12 scenarios
    print("| Scenario | n (base/opt) | base RssAnon (KiB) | opt RssAnon (KiB) | delta RssAnon (MiB) | base VmHWM (KiB) | opt VmHWM (KiB) | delta VmHWM (MiB) |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|")
    for sc in ORDER:
        label, _ = LABELS[sc]
        b = [r for r in clean if r["scenario"] == sc and r["tree"] == "base"]
        o = [r for r in clean if r["scenario"] == sc and r["tree"] == "opt"]
        ba = [float(r["rss_anon_kib"]) for r in b]
        oa = [float(r["rss_anon_kib"]) for r in o]
        bh = [float(r["vm_hwm_kib"]) for r in b]
        oh = [float(r["vm_hwm_kib"]) for r in o]
        bam, oam = med(ba), med(oa)
        bhm, ohm = med(bh), med(oh)
        da = f"{(oam - bam) / 1024.0:+.2f}" if bam is not None and oam is not None else "-"
        dh = f"{(ohm - bhm) / 1024.0:+.2f}" if bhm is not None and ohm is not None else "-"
        print(f"| {label} | {len(b)}/{len(o)} | {fmt_med_range(ba)} | {fmt_med_range(oa)} | {da} | {fmt_med_range(bh)} | {fmt_med_range(oh)} | {dh} |")

    print()
    # Table 3: Hygiene & contention
    print("| Scenario | rows (base/opt) | other ms/s (min-max) | strata ms/s (min-max) | quiet present | fit-llm active | qwen4 active | CONTENDED (base/opt) | CONTENDED_lost (base/opt) | errors |")
    print("|---|---|---:|---:|---:|---:|---:|---|---|---:|")
    for sc in ORDER:
        label, _ = LABELS[sc]
        sr = [r for r in rows if r["scenario"] == sc]
        rb = [r for r in sr if r["tree"] == "base"]
        ro = [r for r in sr if r["tree"] == "opt"]
        oth = [float(r["other_ms_s"]) for r in sr]
        st = [float(r["strata_ms_s"]) for r in sr]
        qp = sum(1 for r in sr if r["q_before"] == "present" and r["q_after"] == "present")
        fa = sum(1 for r in sr if r["fit_before"] == "active" or r["fit_after"] == "active")
        qa = sum(1 for r in sr if r["qwen_before"] == "active" or r["qwen_after"] == "active")
        cb = sum(1 for r in rb if r["contended"] != "no")
        co = sum(1 for r in ro if r["contended"] != "no")
        lb = sum(1 for r in rb if r["contended_lost"] != "no")
        lo = sum(1 for r in ro if r["contended_lost"] != "no")
        errs = sum(int(r["errors"]) for r in sr)
        print(
            f"| {label} | {len(rb)}/{len(ro)} | {min(oth):.1f}-{max(oth):.1f} | {min(st):.1f}-{max(st):.1f} | "
            f"{qp}/{len(sr)} | {fa}/{len(sr)} | {qa}/{len(sr)} | {cb}/{co} | {lb}/{lo} | {errs} |"
        )

if __name__ == "__main__":
    main(sys.argv[1])
