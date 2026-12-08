#!/usr/bin/env python3
"""t23an.py AB_DIR: M13-T23's table. For every profile and connection count (in the order
benchmark.sh runs them), each build's median req/s over the rounds and its ratio to plain and to
pgo-base; then the geometric mean of the ratios over every profile and count."""
import math, re, statistics, sys
from collections import defaultdict
from pathlib import Path

V = ["plain", "pgo-base", "pgo-mix", "pgo-mixeq"]
d = Path(sys.argv[1])
order = (d.parent / "measure").read_text().split() if (d.parent / "measure").exists() else None
best = re.compile(r"=== Best: (\d+) req/s")
runs = defaultdict(list)  # (profile, idx, variant) -> [rps]
for f in sorted(d.glob("*.log")):
    p, v, r = f.name[:-4].rsplit(".", 2)
    for i, m in enumerate(best.finditer(f.read_text(errors="replace"))):
        runs[(p, i, v)].append(int(m.group(1)))
profiles = order or sorted({k[0] for k in runs})
print(f"{'profile':18}{'#':>2} " + "".join(f"{v:>12}" for v in V) + "   mix/plain mixeq/plain base/plain  mix/base mixeq/base  rounds")
g = defaultdict(list)
for p in profiles:
    for i in range(10):
        med = {v: statistics.median(runs[(p, i, v)]) for v in V if runs.get((p, i, v))}
        if len(med) < len(V):
            if med:
                print(f"{p:18}{i:>2}  incomplete: {sorted(med)}")
            break
        n = min(len(runs[(p, i, v)]) for v in V)
        r = {
            "mix/plain": med["pgo-mix"] / med["plain"],
            "mixeq/plain": med["pgo-mixeq"] / med["plain"],
            "base/plain": med["pgo-base"] / med["plain"],
            "mix/base": med["pgo-mix"] / med["pgo-base"],
            "mixeq/base": med["pgo-mixeq"] / med["pgo-base"],
        }
        for k, x in r.items():
            g[k].append(x)
        print(f"{p:18}{i:>2} " + "".join(f"{med[v]:>12,.0f}" for v in V)
              + "   " + "  ".join(f"{x:9.3f}" for x in r.values()) + f"  {n}")
print("geomean" + " " * 69 + "  ".join(f"{math.exp(sum(map(math.log, xs)) / len(xs)):9.3f}" for xs in g.values()))
