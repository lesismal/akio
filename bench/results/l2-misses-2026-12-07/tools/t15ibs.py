#!/usr/bin/env python3
# t15ibs.py fetch|op DATA [N]: user-space IBS samples per function.
#  fetch: fetches, L1i misses (IcMiss) and L2 misses (L2Miss) per function, joined from perf report -D
#         (flags) and perf script (symbols) by time and IP.
#  op:    user loads by data source, and the functions and instructions whose loads missed L2.
import collections, re, subprocess, sys

mode, data = sys.argv[1], sys.argv[2]
N = int(sys.argv[3]) if len(sys.argv) > 3 else 25


def run(*a):
    return subprocess.run(a, capture_output=True, text=True, errors="replace").stdout


if mode == "fetch":
    syms = {}
    for l in run("perf", "script", "-i", data, "--ns", "-F", "time,ip,sym").splitlines():
        m = re.match(r"\s*(\d+)\.(\d+):\s+([0-9a-f]+)\s*(.*)", l)
        if m:
            syms[(int(m[1] + m[2]), int(m[3], 16))] = m[4].strip() or "?"
    flags = None
    tot = collections.Counter(); ic = collections.Counter(); l2 = collections.Counter()
    for l in run("perf", "report", "-D", "-i", data).splitlines():
        if l.startswith("ibs_fetch_ctl:"):
            flags = (" IcMiss 1" in l, " L2Miss 1" in l, " Comp 1" in l)
        m = re.match(r"\S+ (\d+) 0x[0-9a-f]+ \[0x[0-9a-f]+\]: PERF_RECORD_SAMPLE\([^)]*\): \d+/\d+: 0x([0-9a-f]+)", l)
        if m and flags:
            ip = int(m[2], 16)
            if ip >= 0xffff800000000000 or not flags[2]:
                flags = None; continue
            s = syms.get((int(m[1]), ip), "?")
            tot[s] += 1; ic[s] += flags[0]; l2[s] += flags[1]
            flags = None
    T, I, L = sum(tot.values()), sum(ic.values()), sum(l2.values())
    print(f"user fetches {T}, L1i miss {I} ({100*I/max(T,1):.2f}%), L2 miss {L}")
    print(f"{'L1i miss':>8} {'%':>6} {'L2 miss':>7} {'fetches':>8}  function")
    for s, n in ic.most_common(N):
        print(f"{n:8d} {100*n/max(I,1):6.2f} {l2[s]:7d} {tot[s]:8d}  {s[:110]}")
else:
    src = collections.Counter(); fn = collections.Counter(); site = collections.Counter(); loads = 0
    out = run("perf", "script", "-i", data, "-F", "addr,ip,sym,symoff,data_src")
    for l in out.splitlines():
        if "OP LOAD" not in l:
            continue
        m = re.match(r"\s*([0-9a-f]+)\s+\S+\s+\|OP LOAD\|LVL ([^|]*)\|.*\|BLK\s+\S+\s+([0-9a-f]+)\s+(.*)$", l)
        if not m:
            continue
        ip = int(m[3], 16)
        if ip >= 0xffff800000000000:
            continue
        loads += 1; lvl = m[2].strip(); src[lvl] += 1
        if lvl not in ("L1 hit", "L2 hit", "N/A"):
            so = m[4].strip()
            f = so.rsplit("+0x", 1)[0]
            fn[f] += 1; site[so] += 1
    miss = sum(fn.values())
    print(f"user loads {loads}: " + ", ".join(f"{k} {v}" for k, v in src.most_common()))
    print(f"-- loads that missed L2, by function ({miss})")
    for f, n in fn.most_common(N):
        print(f"{n:6d} {100*n/max(miss,1):6.2f}%  {f[:120]}")
    print("-- by instruction")
    for s, n in site.most_common(N):
        print(f"{n:6d}  {s[:140]}")
