#!/usr/bin/env python3
"""Total run_cnt and run_time_ns of every loaded BPF program with the given name."""
import json
import subprocess
import sys


name = sys.argv[1]
raw = subprocess.check_output(["bpftool", "prog", "list", "--json"], stderr=subprocess.DEVNULL)
data = json.loads(raw)
items = data if isinstance(data, list) else [data]
run_cnt = run_time = 0
for p in items:
    if p.get("name") == name:
        run_cnt += int(p.get("run_cnt") or 0)
        run_time += int(p.get("run_time_ns") or 0)
print(run_cnt, run_time)
