#!/usr/bin/env python3
"""Read the raw KCP benchmark logs and print per-cell medians as Markdown."""
import pathlib
import re
import statistics
import sys

raw = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "raw")
meta = (raw / "meta.tsv").read_text().splitlines()
rows = [line.split("\t") for line in meta[1:] if line.strip()]

akio_bulk = re.compile(
    r"kcp bulk: (\d+) MB in (\d+)-byte messages in ([\d.]+)s = (\d+) Mbit/s "
    r"\((\d+) Full, (\d+) sent, (\d+) retransmitted on timeout, (\d+) fast, (\d+) recovered\)"
)
go_bulk = re.compile(
    r"kcp-go bulk: (\d+) MB in (\d+)-byte messages in ([\d.]+)s = (\d+) Mbit/s "
    r"\(blocking Write, \d+ segments out \(data \+ ACK, both sides\), (\d+) retransmitted\)"
)
akio_echo = re.compile(r"kcp echo: (\d+) in ([\d.]+)s = (\d+) msg/s")
go_echo = re.compile(r"kcp-go echo: (\d+) in ([\d.]+)s = (\d+) msg/s")
cpu_re = re.compile(r"cpu [\d.]+s = (\d+(?:\.\d+)?) (ms/MB|us/msg)")

data = {}
for kind, crypt, ds, ps, rnd, variant, rcv in rows:
    path = raw / f"{kind}-{crypt}-d{ds}-p{ps}-{variant}-r{rnd}.log"
    text = path.read_text()
    cpu = cpu_re.search(text)
    assert cpu, path
    rec = None
    if kind == "bulk":
        m = (go_bulk if variant == "go" else akio_bulk).search(text)
        assert m, (path, text)
        if variant == "go":
            value, timeout, fast, recovered = float(m[4]), None, None, None
            retrans = int(m[5])
            sent = None
        else:
            value = float(m[4])
            sent, timeout, fast, recovered = int(m[6]), int(m[7]), int(m[8]), int(m[9])
            retrans = timeout + fast
        rec = {
            "value": value,
            "cpu": float(cpu[1]),
            "cpu_unit": cpu[2],
            "timeout": timeout,
            "fast": fast,
            "retrans": retrans,
            "recovered": recovered,
            "sent": sent,
            "rcv": int(rcv),
        }
    else:
        m = (go_echo if variant == "go" else akio_echo).search(text)
        assert m, (path, text)
        rec = {
            "value": float(m[3]),
            "cpu": float(cpu[1]),
            "cpu_unit": cpu[2],
            "rcv": int(rcv),
        }
    data.setdefault((kind, crypt, int(ds), int(ps), variant), []).append(rec)


def med(values):
    return statistics.median(values) if values else None


def fmt(v):
    if v is None:
        return "–"
    if isinstance(v, float):
        return f"{v:.2f}"
    return str(v)


def cell_name(kind, crypt, ds, ps):
    return f"{crypt} FEC {ds}/{ps}"


variant_names = {"main": "main", "opt": "M15-T56", "go": "kcp-go v5"}
print("## Bulk (median of rounds; 512 MB unless stated in raw/run.log)\n")
print("| Cell | Variant | Mbit/s | CPU ms/MB | timeout | fast | retrans | recovered | RcvbufErrors |")
print("|---|---|---:|---:|---:|---:|---:|---:|---:|")
for (kind, crypt, ds, ps), in sorted({(k[:4],) for k in data if k[0] == "bulk"}):
    key = (kind, crypt, ds, ps)
    for variant in ("main", "opt", "go"):
        v = data.get((*key, variant))
        if not v:
            continue
        print(
            "| "
            + " | ".join(
                [
                    cell_name(*key),
                    variant_names[variant],
                    fmt(med([x["value"] for x in v])),
                    fmt(med([x["cpu"] for x in v])),
                    fmt(med([x["timeout"] for x in v if x["timeout"] is not None])),
                    fmt(med([x["fast"] for x in v if x["fast"] is not None])),
                    fmt(med([x["retrans"] for x in v])),
                    fmt(med([x["recovered"] for x in v if x["recovered"] is not None])),
                    fmt(med([x["rcv"] for x in v])),
                ]
            )
            + " |"
        )
print("\n## Echo (median of rounds; 64 B × 64 in flight)\n")
print("| Cell | Variant | msg/s | CPU µs/msg | RcvbufErrors |")
print("|---|---|---:|---:|---:|")
for key in sorted({k[:4] for k in data if k[0] == "echo"}):
    for variant in ("main", "opt", "go"):
        v = data.get((*key, variant))
        if not v:
            continue
        print(
            "| "
            + " | ".join(
                [
                    cell_name(*key),
                    variant_names[variant],
                    fmt(med([x["value"] for x in v])),
                    fmt(med([x["cpu"] for x in v])),
                    fmt(med([x["rcv"] for x in v])),
                ]
            )
            + " |"
        )
print("\n## Opt ratios (medians)\n")
print("| Cell | kind | M15-T56 / main | M15-T56 / kcp-go v5 |")
print("|---|---|---:|---:|")
for key in sorted({k[:4] for k in data}):
    kind = key[0]
    opt = med([x["value"] for x in data.get((*key, "opt"), [])])
    base = med([x["value"] for x in data.get((*key, "main"), [])])
    go = med([x["value"] for x in data.get((*key, "go"), [])])
    if not opt or not base or not go:
        continue
    print(f"| {cell_name(*key)} | {kind} | {opt/base:.3f} | {opt/go:.3f} |")
