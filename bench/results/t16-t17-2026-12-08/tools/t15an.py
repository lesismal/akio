#!/usr/bin/env python3
# t15an.py DIR: per-request counters from the stat files of t15.sh, per framework and round.
import glob, os, re, sys, statistics as st

D = sys.argv[1]
WIN = 4.0  # seconds of each perf stat pass


def rps(log):
    t = open(log, errors="replace").read()
    m = re.findall(r"([0-9]+) requests in ([0-9.]+)s", t)
    if m:
        return float(m[-1][0]) / float(m[-1][1])
    m = re.findall(r'"rps":\s*([0-9.]+)', t)
    return float(m[-1]) if m else None


def stat(path):
    out = {}
    for line in open(path):
        f = line.strip().split(",")
        if len(f) < 3 or not f[0].replace(".", "").isdigit():
            continue
        out[f[2]] = float(f[0])
    return out


rows = {}
for log in sorted(glob.glob(f"{D}/*.r?.log")):
    base = log[:-4]
    fw, r = os.path.basename(base).rsplit(".", 1)
    q = rps(log)
    s = {}
    for k in ("stat1", "stat2"):
        if os.path.exists(f"{base}.{k}"):
            s.update(stat(f"{base}.{k}"))
    ok = open(f"{base}.ok").read().strip() if os.path.exists(f"{base}.ok") else "?"
    rows.setdefault(fw, []).append((r, q, s, ok))

keys = [
    ("cycles:u", "user cycles"),
    ("instructions:u", "user instr"),
    ("cycles:k", "kernel cycles"),
    ("l2_cache_req_stat.ic_dc_miss_in_l2:u", "L2 miss u"),
    ("l2_cache_req_stat.ic_fill_miss:u", "  ic fill u"),
    ("l2_cache_req_stat.ls_rd_blk_c:u", "  dc read u"),
    ("l2_cache_req_stat.ic_dc_miss_in_l2:k", "L2 miss k"),
    ("l2_cache_req_stat.ic_fill_miss:k", "  ic fill k"),
    ("l2_cache_req_stat.ls_rd_blk_c:k", "  dc read k"),
    ("ic_tag_hit_miss.instruction_cache_miss:u", "L1i miss u"),
    ("l2_request_g1.l2_hw_pf:u", "L2 hw pf u"),
]
for fw, rs in rows.items():
    print(f"== {fw}")
    for r, q, s, ok in rs:
        print(f"  {r}: {q:,.0f} req/s {ok}")
    for k, name in keys:
        vals = [s[k] / (q * WIN) for r, q, s, ok in rs if q and k in s]
        if vals:
            print(f"  {name:14s} " + " ".join(f"{v:8.2f}" for v in vals) + f"   median {st.median(vals):8.2f}")
