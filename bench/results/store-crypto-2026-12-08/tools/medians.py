"""Medians of raw/ab.log (five rounds): akio base/new/new-portable, RustCrypto and Go."""
import re, statistics, sys
from collections import defaultdict
rows = defaultdict(list)
sec = None
for line in open(sys.argv[1]):
    if line.startswith('--- '):
        sec = line[4:].strip()
        continue
    m = re.match(r'argon2id (t=\d m=\s*\d+ KiB p=\d)\s+akio\s+([\d.]+) ms\s+argon2\s+([\d.]+)', line)
    if m:
        k = m.group(1)
        rows[('argon2', k, sec)].append(float(m.group(2)))
        rows[('argon2', k, 'rustcrypto')].append(float(m.group(3)))
        continue
    m = re.match(r'argon2id (t=\d m=\s*\d+ KiB p=\d)\s+go\s+([\d.]+)', line)
    if m:
        rows[('argon2', m.group(1), 'go')].append(float(m.group(2)))
        continue
    m = re.match(r'blake2b-512\s+(\d+) B\s+akio\s+([\d.]+) MB/s\s+blake2\s+([\d.]+)', line)
    if m:
        rows[('blake2b', m.group(1), sec)].append(float(m.group(2)))
        rows[('blake2b', m.group(1), 'blake2')].append(float(m.group(3)))
        continue
    m = re.match(r'blake2b-512\s+(\d+) B\s+go\s+([\d.]+)', line)
    if m:
        rows[('blake2b', m.group(1), 'go')].append(float(m.group(2)))
for k in sorted(rows):
    v = rows[k]
    print(f"{k[0]:8} {k[1]:24} {k[2]:22} n={len(v):2} median {statistics.median(v):10.3f}  min {min(v):10.3f} max {max(v):10.3f}")
