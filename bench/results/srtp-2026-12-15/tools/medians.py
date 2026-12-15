#!/usr/bin/env python3
"""Medians of the SRTP microbenchmark (M15-T22): akio_srtp vs libsrtp, ns per packet.

    bench/results/srtp-2026-12-15/tools/medians.py raw/akio.log raw/libsrtp.log

Each log holds one line per case per process run,
`<label> <payload> B  protect <ns> ns <MB/s> MB/s  unprotect <ns> ns <MB/s> MB/s`, under
`# round N` markers. Prints one Markdown table: the medians (and min-max) over the rounds for
each side and akio / libsrtp for protect and unprotect (below 1.00 = akio faster).
"""
import collections
import re
import statistics as st
import sys

CASE = re.compile(
    r"^(.+?)\s+(\d+) B\s+protect\s+([\d.]+) ns\s+[\d.]+ MB/s\s+unprotect\s+([\d.]+) ns"
)


def parse(path):
    d = collections.defaultdict(lambda: {"p": [], "u": []})
    for line in open(path):
        m = CASE.match(line)
        if m:
            key = f"{m.group(1).strip()} {m.group(2)} B"
            d[key]["p"].append(float(m.group(3)))
            d[key]["u"].append(float(m.group(4)))
    return d


def main():
    akio = parse(sys.argv[1])
    ref = parse(sys.argv[2])
    keys = [k for k in akio if k in ref]
    if not keys:
        sys.exit("no cases in common")
    print("| Case | akio protect, ns | libsrtp protect, ns | akio / libsrtp | akio unprotect, ns | libsrtp unprotect, ns | akio / libsrtp |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    for k in keys:
        row = [k]
        for op in ("p", "u"):
            a = st.median(akio[k][op])
            b = st.median(ref[k][op])
            row += [f"{a:.1f}", f"{b:.1f}", f"{a / b:.2f}"]
        print("| " + " | ".join(row) + " |")
    # Geometric mean of the ratios over the cases, for the summary line.
    for op, name in (("p", "protect"), ("u", "unprotect")):
        rs = [st.median(akio[k][op]) / st.median(ref[k][op]) for k in keys]
        mean = st.geometric_mean(rs)
        print(f"\n{name}: akio / libsrtp geometric mean over {len(rs)} cases {mean:.2f}, "
              f"range {min(rs):.2f}-{max(rs):.2f}")


if __name__ == "__main__":
    main()
