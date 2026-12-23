#!/usr/bin/env python3
"""composite.py RESULTS_PARENT FW_DIRS... -- HttpArena composite (per family h1/h2/h3/grpc/ws)
through HttpArena's own scorer (run from the HttpArena checkout's scripts/). Meta from each
framework's meta.json, so local entries score like published ones."""
import json, sys
from pathlib import Path
sys.path.insert(0, ".")
import gen_leaderboard_data as g
rparent = Path(sys.argv[1])
g.RESULTS = g.load_results(rparent)
frameworks = {}
for d in sys.argv[2:]:
    m = json.load(open(f"../frameworks/{d}/meta.json"))
    frameworks[m.get("display_name", d)] = {**m, "dir": d}
meta = g.build_meta(frameworks, {}, {}, {})
_, docs = g.build_docs()
profiles, results, _ = g.build_profiles(g.RESULTS, docs)
agg = g.badge_aggregate(profiles, results)
out = {}
for scope in ("h1", "h2", "h3", "grpc", "ws", "db"):
    for rank, (fw, score) in enumerate(g.badge_composite(agg, profiles, meta, scope, ("flagship", "emerging", "experimental"), show_tuned=True), 1):
        out.setdefault(fw, {})[scope] = {"score": round(score, 1), "rank": rank}
print(json.dumps(out, indent=1))
# Per-profile points (0-1000), exactly the terms badge_composite() sums.
types = ("flagship", "emerging", "experimental")
in_league = lambda fw: meta.get(fw, {}).get("type", "emerging") in types
eff = g._eff_fn(agg, in_league)
prof = {p["id"]: p for p in profiles}
pts = {}
for p in profiles:
    pid = p["id"]
    fws = [fw for fw in agg["avg"].get(pid, {}) if in_league(fw)]
    if pid in g._lat.FULL_RATE:
        ls = g.lat_scores(pid); m = max((ls.get(fw, 0) for fw in fws), default=0)
        for fw in fws:
            if g._scored_for(prof, meta, pid, fw) and m > 0: pts.setdefault(fw, {})[pid] = round(ls.get(fw, 0) / m * 1000, 1)
    else:
        m = max((eff(pid, fw) for fw in fws), default=0)
        for fw in fws:
            if g._scored_for(prof, meta, pid, fw) and m > 0: pts.setdefault(fw, {})[pid] = round(eff(pid, fw) / m * 1000, 1)
json.dump({"family": g.FAMILY_OF_CAT, "cmp_factor": {fw: {s: g._cmp_factor(meta, fw, s) for s in ("h1","h2","h3","grpc","ws")} for fw in meta}, "points": pts}, open(str(rparent) + "/points.json", "w"), indent=1)
