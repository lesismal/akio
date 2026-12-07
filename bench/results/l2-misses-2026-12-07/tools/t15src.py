#!/usr/bin/env python3
# t15src.py BIN DATA...: user loads that missed L2 (IBS op), per instruction, with source lines (addr2line -i)
# and the data address's offset within its 64-byte line.
import collections, re, subprocess, sys
BIN = sys.argv[1]
syms = {}
for l in subprocess.run(["nm", "-C", "--defined-only", BIN], capture_output=True, text=True).stdout.splitlines():
    p = l.split(" ", 2)
    if len(p) == 3 and p[1] in "tTwW":
        syms.setdefault(p[2], int(p[0], 16))
site = collections.Counter(); lines = collections.defaultdict(collections.Counter)
for d in sys.argv[2:]:
    out = subprocess.run(["perf", "script", "-i", d, "-F", "addr,ip,sym,symoff,data_src"], capture_output=True, text=True, errors="replace").stdout
    for l in out.splitlines():
        m = re.match(r"\s*([0-9a-f]+)\s+\S+\s+\|OP LOAD\|LVL ([^|]*)\|.*\|BLK\s+\S+\s+([0-9a-f]+)\s+(.*)$", l)
        if not m or int(m[3], 16) >= 0xffff800000000000 or m[2].strip() in ("L1 hit", "L2 hit", "N/A"):
            continue
        so = m[4].strip(); site[so] += 1; lines[so][int(m[1], 16) & 63] += 1
tot = sum(site.values()); acc = 0
for so, n in site.most_common(30):
    acc += n
    f, off = so.rsplit("+0x", 1)
    a = syms.get(f)
    src = "?"
    if a is not None:
        r = subprocess.run(["addr2line", "-f", "-i", "-C", "-e", BIN, hex(a + int(off, 16))], capture_output=True, text=True).stdout.split("\n")
        pairs = [(r[i], r[i + 1]) for i in range(0, len(r) - 1, 2)]
        src = " <- ".join(f"{fn.split('::')[-1][:28]}@{fl.split('/src/')[-1]}" for fn, fl in pairs[:3])
    offs = ",".join(str(o) for o, _ in lines[so].most_common(2))
    print(f"{n:5d} {100*acc/tot:5.1f}%  {f.split('>::')[-1][:24]}+0x{off}  line+{offs}  {src}")
