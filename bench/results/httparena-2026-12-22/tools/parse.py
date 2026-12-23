#!/usr/bin/env python3
"""parse.py OUT_DIR LOGDIR [LOGDIR...]

Parses HttpArena benchmark.sh logs (r<R>_<fw>.log) and the sampler's per-second cgroup
samples (LOGDIR/samples) into
  OUT_DIR/rows.json                    one row per (round, fw, profile, conns): the best run's
                                       rps, CPU%, Mem, p50/p99/mean latency, cpu/req, and the
                                       container's sampled memory (peak, average) and CPU
  OUT_DIR/results-r<R>/<fw>.json       the round's rows in the site/data/results format
                                       save_result() writes, for HttpArena's composite scorer
  OUT_DIR/results-median/<fw>.json     the same with every number the median over rounds
"""
import json, re, sys, os, glob, statistics as st
from collections import defaultdict

HDR = re.compile(r"^=== (\S+) / (\S+) / (\d+)c \(tool=([\w-]+)\) ===")
RUN = re.compile(r"^\[run (\d+)/(\d+)\]")
CPUMEM = re.compile(r"^\[info\] CPU ([\d.]+)% \| Mem (\S+)")
BEST = re.compile(r"^=== Best: ([\d.]+) req/s \(CPU: ([\d.]+)%, Mem: (\S+)\) ===")
FIXED = re.compile(r"^=== Fixed-rate: cpu/req ([\d.]+)us \| p99 ([\d.]+)(\w+) \| p99.9 (\S+) \| rate_ratio ([\d.]+)")
EXACT = re.compile(r"exact CPU: ([\d.]+) core-seconds")
WINS = re.compile(r"run (\d+) wins")


def ms(v, unit):
    v = float(v)
    return {"us": v / 1000, "ms": v, "s": v * 1000}[unit]


def tm(s):
    m = re.match(r"([\d.]+)(us|ms|s)$", s)
    return ms(m.group(1), m.group(2)) if m else None


def parse_run(lines):
    r = {}
    txt = "".join(lines)
    # zrk JSON
    i = txt.find("{\n")
    if '"zrk_version"' in txt and i >= 0:
        depth = 0
        for j, ch in enumerate(txt[i:], i):
            depth += ch == "{"
            depth -= ch == "}"
            if depth == 0:
                break
        try:
            z = json.loads(txt[i:j + 1])
            lu = z["latency_us"]
            r.update(rps=z["achieved_rate"], p50=lu["p50"] / 1000, p99=lu["p99"] / 1000,
                     mean=lu["mean"] / 1000, status_2xx=z["status_codes"]["2xx"],
                     rate_ratio=z.get("rate_ratio"), target_rate=z.get("target_rate"),
                     p999=lu.get("p99_9", 0) / 1000)
        except Exception:
            pass
    for ln in lines:
        s = ln.strip()
        m = re.match(r"Latency\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)$", s)  # gcannon
        if m and "Stdev" not in s:
            r.update(mean=tm(m.group(1)), p50=tm(m.group(2)), p99=tm(m.group(4)))
        m = re.match(r"Latency\s+(\S+)\s+(\S+)\s+(\S+)\s+([\d.]+%)$", s)  # wrk: avg stdev max
        if m:
            r.update(mean=tm(m.group(1)))
        m = re.match(r"request\s+:\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", s)  # h2load
        if m:
            r.update(p50=tm(m.group(3)), p99=tm(m.group(5)), mean=tm(m.group(6)))
        m = re.match(r"Throughput:\s+([\d.]+)([KM]?) req/s", s)
        if m:
            r["rps"] = float(m.group(1)) * {"": 1, "K": 1e3, "M": 1e6}[m.group(2)]
        m = re.match(r"finished in [\d.]+s, ([\d.]+) req/s", s)
        if m:
            r["rps"] = float(m.group(1))
        m = re.match(r"Requests/sec:\s+([\d.]+)", s)
        if m:
            r["rps"] = float(m.group(1))
        m = CPUMEM.match(s)
        if m:
            r.update(cpu=float(m.group(1)), mem=m.group(2))
    return r


def parse_log(path):
    out = []
    cur = None
    runs = []
    buf = None
    for ln in open(path, errors="replace"):
        m = HDR.match(ln)
        if m:
            cur = dict(fw=m.group(1), prof=m.group(2), conns=int(m.group(3)), tool=m.group(4))
            runs, buf = [], None
            continue
        if cur is None:
            continue
        m = RUN.match(ln)
        if m:
            if buf is not None:
                runs.append(parse_run(buf))
            buf = []
            continue
        if ln.startswith("[info] ") and "wins" in ln:
            cur["win"] = int(WINS.search(ln).group(1)) - 1
        m = BEST.match(ln)
        if m:
            if buf is not None:
                runs.append(parse_run(buf))
                buf = None
            cur.update(rps=float(m.group(1)), cpu=float(m.group(2)), mem=m.group(3), nruns=len(runs))
            w = cur.get("win")
            if w is None:  # benchmark.sh picks the best rps; match its CPU/Mem line
                cand = [k for k, r in enumerate(runs) if r.get("cpu") == cur["cpu"] and r.get("mem") == cur["mem"]]
                w = cand[0] if cand else max(range(len(runs)), key=lambda k: runs[k].get("rps", 0)) if runs else None
            if w is not None and w < len(runs):
                for k in ("p50", "p99", "mean", "status_2xx", "rate_ratio", "target_rate", "p999"):
                    if runs[w].get(k) is not None:
                        cur[k] = runs[w][k]
            cur["runs_rps"] = [r.get("rps") for r in runs]
            if cur["prof"] not in ("latency-1m", "latency-10k", "8gbit"):
                out.append(cur)
                cur = None
            continue
        m = EXACT.search(ln)
        if m:
            cur["cpu_usec"] = float(m.group(1)) * 1e6
        m = FIXED.match(ln)
        if m:
            cur["cpu_per_req"] = float(m.group(1))
            cur["p99"] = ms(m.group(2), m.group(3))
            cur["rate_ratio"] = float(m.group(5))
            out.append(cur)
            cur = None
        if buf is not None:
            buf.append(ln)
    return out


def mib(s):
    m = re.match(r"([\d.]+)(KiB|MiB|GiB|B)", s or "")
    if not m:
        return None
    return float(m.group(1)) * {"B": 1 / 2**20, "KiB": 1 / 1024, "MiB": 1, "GiB": 1024}[m.group(2)]


def samples(d):
    """container id -> (name, [(t, cur_bytes, peak_bytes, usage_usec)]) in start order."""
    by = {}
    order = []
    f = os.path.join(d, "samples")
    if not os.path.exists(f):
        return []
    for ln in open(f):
        p = ln.split()
        if len(p) < 6:
            continue
        t, cid, name = float(p[0]), p[1], p[2]
        try:
            cur, peak, use = int(p[3]), int(p[4]), int(p[5])
        except ValueError:
            continue
        if cid not in by:
            by[cid] = (name, [])
            order.append(cid)
        by[cid][1].append((t, cur, peak, use))
    return [(cid, by[cid][0], by[cid][1]) for cid in order]


def main():
    od = sys.argv[1]
    os.makedirs(od, exist_ok=True)
    rows = []
    for d in sys.argv[2:]:
        conts = samples(d)
        for f in sorted(glob.glob(os.path.join(d, "r*_*.log"))):
            rnd = int(os.path.basename(f).split("_")[0][1:])
            fwname = os.path.basename(f)[len(f"r{rnd}_"):-4]
            secs = parse_log(f)
            # every section starts one httparena-bench-<fw> container, in order
            mine = [c for c in conts if c[1] == f"httparena-bench-{fwname}"]
            for k, s in enumerate(secs):
                s["round"] = rnd
                if k < len(mine) and len(mine) == len(secs):
                    smp = mine[k][2]
                    s["rss_peak_mib"] = max(x[2] for x in smp) / 2**20
                    s["rss_avg_mib"] = st.mean(x[1] for x in smp) / 2**20
                    if len(smp) > 1:
                        s["cg_cpu_s"] = (smp[-1][3] - smp[0][3]) / 1e6
                        s["cg_wall_s"] = smp[-1][0] - smp[0][0]
                rows.append(s)
    json.dump(rows, open(os.path.join(od, "rows.json"), "w"), indent=1)

    def site_row(fw, rs):
        med = lambda k: st.median([r[k] for r in rs if r.get(k) is not None]) if any(r.get(k) is not None for r in rs) else None
        rps = med("rps")
        row = {"framework": fw, "language": "", "rps": rps, "cpu": f"{med('cpu'):.1f}%",
               "memory": f"{st.median([mib(r['mem']) for r in rs]):.0f}MiB",
               "connections": rs[0]["conns"], "bandwidth": "0",
               "status_2xx": int(med("status_2xx") or 0)}
        if med("mean") is not None:
            row["avg_latency"] = f"{med('mean') * 1000:.1f}us"
        if med("p99") is not None:
            row["p99_latency"] = f"{med('p99') * 1000:.1f}us"
        if med("p50") is not None:
            row["p50_latency"] = f"{med('p50') * 1000:.1f}us"
        if rs[0]["prof"] in ("latency-1m", "latency-10k", "8gbit"):
            row.update(cpu_per_req_us=med("cpu_per_req"), rate_ratio=med("rate_ratio"),
                       target_rate=med("target_rate"), cpu_usec=med("cpu_usec"))
        return row

    groups = defaultdict(list)
    for r in rows:
        groups[(r["fw"], f"{r['prof']}-{r['conns']}")].append(r)
    rounds = sorted({r["round"] for r in rows})
    for tag, sel in [(f"r{n}", (lambda n: lambda r: r["round"] == n)(n)) for n in rounds] + [("median", lambda r: True)]:
        res = defaultdict(dict)
        for (fw, key), rs in groups.items():
            rs = [r for r in rs if sel(r)]
            if rs:
                res[fw][key] = site_row(fw, rs)
        dd = os.path.join(od, f"results-{tag}", "results")
        os.makedirs(dd, exist_ok=True)
        for fw, rr in res.items():
            json.dump({"framework": fw, "results": rr}, open(os.path.join(dd, f"{fw}.json"), "w"), indent=1)


main()
