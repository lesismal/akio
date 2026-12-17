#!/usr/bin/env python3
"""Summarise M15-T46 raw/rows.tsv: valid medians, min-max ranges, same-round ratios and hygiene."""

import csv
import statistics
import sys
from collections import defaultdict

SHARED_CASES = [
    "rsa2048_enc_sha1",
    "rsa2048_enc_sha256",
    "rsa2048_dec_sha1",
    "rsa2048_dec_sha256",
    "rsa4096_enc_sha1",
    "rsa4096_enc_sha256",
    "rsa4096_dec_sha1",
    "rsa4096_dec_sha256",
    "rsa2048_pem_enc_sha1",
]

AKIO_BASELINES = [
    "rsa2048_verify_sha256",
    "rsa2048_sign_sha256",
    "rsa4096_verify_sha256",
    "rsa4096_sign_sha256",
]

INTERNAL_RATIOS = [
    ("rsa2048_enc_sha1 / verify_sha256", "rsa2048_enc_sha1", "rsa2048_verify_sha256"),
    ("rsa2048_enc_sha256 / verify_sha256", "rsa2048_enc_sha256", "rsa2048_verify_sha256"),
    ("rsa2048_dec_sha1 / sign_sha256", "rsa2048_dec_sha1", "rsa2048_sign_sha256"),
    ("rsa2048_dec_sha256 / sign_sha256", "rsa2048_dec_sha256", "rsa2048_sign_sha256"),
    ("rsa4096_enc_sha1 / verify_sha256", "rsa4096_enc_sha1", "rsa4096_verify_sha256"),
    ("rsa4096_enc_sha256 / verify_sha256", "rsa4096_enc_sha256", "rsa4096_verify_sha256"),
    ("rsa4096_dec_sha1 / sign_sha256", "rsa4096_dec_sha1", "rsa4096_sign_sha256"),
    ("rsa4096_dec_sha256 / sign_sha256", "rsa4096_dec_sha256", "rsa4096_sign_sha256"),
    ("rsa2048_pem_enc_sha1 / enc_sha1", "rsa2048_pem_enc_sha1", "rsa2048_enc_sha1"),
]


def fmt_rate(vals):
    if not vals:
        return "- (n=0)"
    med = statistics.median(vals)
    lo, hi = min(vals), max(vals)
    return f"{med:,.1f} ({lo:,.1f}-{hi:,.1f}, n={len(vals)})"


def fmt_us(vals):
    if not vals:
        return "-"
    med = statistics.median(vals)
    return f"{med:,.1f}"


def fmt_ratio(vals):
    if not vals:
        return "- (n=0)"
    med = statistics.median(vals)
    lo, hi = min(vals), max(vals)
    return f"**{med:.2f}x** ({lo:.2f}-{hi:.2f}x, n={len(vals)})"


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "raw/rows.tsv"
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))

    total = len(rows)
    contended = [r for r in rows if r["contended"] == "yes"]
    lost = [r for r in rows if r["lost"] == "yes"]
    valid = [r for r in rows if r["contended"] == "no" and r["lost"] == "no"]

    by_tc = defaultdict(list)
    by_tcr = {}
    for r in valid:
        key = (r["tool"], r["case"])
        rate = float(r["ops_per_s"])
        us = float(r["us_per_op"])
        by_tc[key].append((rate, us))
        by_tcr[(r["tool"], r["case"], int(r["round"]))] = rate

    rounds = sorted({int(r["round"]) for r in rows})

    print(f"Rows: {total} total, {len(valid)} valid, {len(contended)} contended, {len(lost)} lost")
    if valid:
        loads = [float(r["load"]) for r in valid]
        others = [float(r["other_ms_s"]) for r in valid]
        engs = [float(r["engine_ms_s"]) for r in valid]
        print(
            f"Valid hygiene: load {min(loads):.2f}-{max(loads):.2f}, "
            f"other {min(others):.1f}-{max(others):.1f} ms/s, "
            f"engine {min(engs):.1f}-{max(engs):.1f} ms/s"
        )
    print()

    print("## Shared OAEP cases (ops/s, median and min-max over valid rows)")
    print()
    print(
        "| Case | akio ops/s (µs/op) | OpenSSL ops/s (µs/op) | Go ops/s (µs/op) "
        "| akio/OpenSSL (same-round) | akio/Go (same-round) |"
    )
    print("|---|---:|---:|---:|---:|---:|")
    for c in SHARED_CASES:
        ak = [x[0] for x in by_tc[("akio", c)]]
        ak_us = [x[1] for x in by_tc[("akio", c)]]
        os_ = [x[0] for x in by_tc[("openssl", c)]]
        os_us = [x[1] for x in by_tc[("openssl", c)]]
        go_ = [x[0] for x in by_tc[("go", c)]]
        go_us = [x[1] for x in by_tc[("go", c)]]

        r_os = [
            by_tcr[("akio", c, r)] / by_tcr[("openssl", c, r)]
            for r in rounds
            if ("akio", c, r) in by_tcr and ("openssl", c, r) in by_tcr
        ]
        r_go = [
            by_tcr[("akio", c, r)] / by_tcr[("go", c, r)]
            for r in rounds
            if ("akio", c, r) in by_tcr and ("go", c, r) in by_tcr
        ]
        print(
            f"| `{c}` | {fmt_rate(ak)} / {fmt_us(ak_us)} µs "
            f"| {fmt_rate(os_)} / {fmt_us(os_us)} µs "
            f"| {fmt_rate(go_)} / {fmt_us(go_us)} µs "
            f"| {fmt_ratio(r_os)} | {fmt_ratio(r_go)} |"
        )
    print()

    print("## akio internal baselines (PKCS#1 v1.5 verify/sign on the same keys)")
    print()
    print("| Case | akio ops/s (min-max, n) | median µs/op |")
    print("|---|---:|---:|")
    for c in AKIO_BASELINES:
        ak = [x[0] for x in by_tc[("akio", c)]]
        ak_us = [x[1] for x in by_tc[("akio", c)]]
        print(f"| `{c}` | {fmt_rate(ak)} | {fmt_us(ak_us)} |")
    print()

    print("## akio OAEP vs akio PKCS#1 v1.5 same-round ratios")
    print()
    print("| Ratio | median (min-max, n) |")
    print("|---|---:|")
    for label, num, den in INTERNAL_RATIOS:
        vals = [
            by_tcr[("akio", num, r)] / by_tcr[("akio", den, r)]
            for r in rounds
            if ("akio", num, r) in by_tcr and ("akio", den, r) in by_tcr
        ]
        print(f"| `{label}` | {fmt_ratio(vals)} |")


if __name__ == "__main__":
    main()
