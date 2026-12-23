#!/usr/bin/env python3
"""delta.py OLD_RAW NEW_RAW -> markdown: composite and per-test medians, new vs old, per framework."""
import json, sys, statistics as st, re
from collections import defaultdict
O, N = sys.argv[1], sys.argv[2]
FWS = ["akio-steal", "akio-evloop", "akio-uring", "aegon", "viltrum", "ntex", "dusty", "actix", "fib"]
FAM = ["h1", "h2", "h3", "grpc", "ws"]
FIXED = ("latency-10k", "latency-1m", "8gbit")

def mib(s):
    m = re.match(r"([\d.]+)(KiB|MiB|GiB|B)", s or "")
    return float(m.group(1)) * {"B": 1 / 2**20, "KiB": 1 / 1024, "MiB": 1, "GiB": 1024}[m.group(2)] if m else None

def comp(d):
    c = {t: json.load(open(f"{d}/composite-{t}.json")) for t in ("r1", "r2", "r3")}
    return {fw: {f: st.median([c[t][fw][f]["score"] for t in c if f in c[t].get(fw, {})]) for f in FAM if f in c["r1"].get(fw, {})} for fw in FWS}

def rows(d):
    g = defaultdict(list)
    for r in json.load(open(f"{d}/rows.json")):
        g[(r["prof"], r["conns"], r["fw"])].append(r)
    out = {}
    for k, rs in g.items():
        med = lambda key: st.median([r[key] for r in rs if r.get(key) is not None]) if any(r.get(key) is not None for r in rs) else None
        out[k] = {"rps": med("rps"), "cpr": med("cpu_per_req"), "p99": med("p99"), "mean": med("mean"),
                  "mem": st.median([mib(r["mem"]) for r in rs if mib(r["mem"]) is not None] or [0])}
    return out

co, cn = comp(O), comp(N)
print("## composite (median of 3 rounds): new vs old\n")
print("| framework | " + " | ".join(FAM) + " | sum |")
print("|---|" + "---:|" * (len(FAM) + 1))
for fw in FWS:
    cells = []; so = sn = 0
    for f in FAM:
        if f not in cn[fw]:
            cells.append("—"); continue
        a, b = co[fw].get(f), cn[fw][f]
        so += a or 0; sn += b
        cells.append(f"{b:.0f} ({(b / a - 1) * 100:+.1f}%)" if a else f"{b:.0f}")
    print(f"| {fw} | " + " | ".join(cells) + (f" | {sn:.0f} ({(sn / so - 1) * 100:+.1f}%) |" if so else f" | {sn:.0f} |"))

ro, rn = rows(O), rows(N)
keys = sorted({(p, c) for p, c, _ in rn}, key=lambda k: (k[0], k[1]))
print("\n## per test, akio: new vs old (median of 3 rounds)\n")
print("Throughput rows: req/s change. Fixed-rate rows (latency-*, 8gbit): CPU µs/req change (negative is better) and mean latency.\n")
print("| test | steal | evloop | uring | steal Mem MiB (old→new) | evloop Mem MiB (old→new) | controls (others, median change) |")
print("|---|---:|---:|---:|---:|---:|---:|")
for p, c in keys:
    fixed = p in FIXED
    def d(fw):
        a, b = ro.get((p, c, fw)), rn.get((p, c, fw))
        if not a or not b: return None
        if fixed:
            return (b["cpr"] / a["cpr"] - 1) * 100, f"{a['cpr']:.2f}→{b['cpr']:.2f} µs/req ({(b['cpr'] / a['cpr'] - 1) * 100:+.1f}%), mean {a['mean']*1000:.0f}→{b['mean']*1000:.0f} µs"
        return (b["rps"] / a["rps"] - 1) * 100, f"{(b['rps'] / a['rps'] - 1) * 100:+.1f}%"
    s, e, u = d("akio-steal"), d("akio-evloop"), d("akio-uring")
    if not s and not e and not u: continue
    ctl = [d(fw)[0] for fw in FWS[3:] if d(fw)]
    mem = lambda fw: f"{ro[(p,c,fw)]['mem']:.0f}→{rn[(p,c,fw)]['mem']:.0f}" if (p,c,fw) in ro and (p,c,fw) in rn else "–"
    print(f"| {p} {c}c | {s[1] if s else '–'} | {e[1] if e else '–'} | {u[1] if u else '–'} | {mem('akio-steal')} | {mem('akio-evloop')} | {f'{st.median(ctl):+.1f}%' if ctl else '–'} |")
