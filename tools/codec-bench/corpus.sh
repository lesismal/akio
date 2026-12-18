#!/usr/bin/env bash
# Builds the corpus of `codec-bench brotli|zstd|lz4|lz4-block|snappy|snappy-xerial` in DIR
# (default target/codec-corpus): typical HTTP payloads made from this repository (the
# workspace's `cargo metadata` JSON, the largest rustdoc HTML page and the search JavaScript of
# akio-http's documentation, two DER certificate chains), with KAFKA=1 deterministic
# Kafka-sized JSON record batches (16 KiB, 64 KiB, 1 MiB), and, with SILESIA=1, the Silesia
# corpus as one tar (downloaded once from its home page).
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
dir=${1:-$root/target/codec-corpus}
mkdir -p "$dir"
cd "$root"
if [ "${HTTP:-1}" = 1 ]; then
  cargo metadata --format-version 1 > "$dir/metadata.json"
  doc=$dir/doc-target
  CARGO_TARGET_DIR=$doc cargo doc -p akio-http --no-deps -q
  cp "$(ls -S "$doc"/doc/akio_http/*.html | head -1)" "$dir/page.html"
  cp "$(ls -S "$doc"/doc/static.files/search-*.js | head -1)" "$dir/search.js"
  rm -rf "$doc"
  cp crates/akio-brotli/tests/data/github.com.chain.der crates/akio-brotli/tests/data/www.wikipedia.org.chain.der "$dir/"
fi
if [ "${KAFKA:-0}" = 1 ]; then
  python3 - "$dir" <<'PY'
import sys, os

out_dir = sys.argv[1]
services = ["ingress", "checkout", "billing", "catalog", "notify", "auth", "search", "stream"]
paths = [
    "/api/v1/orders", "/api/v1/users/profile", "/api/v1/items/search",
    "/api/v2/payments/capture", "/api/v1/events/ingest", "/healthz",
    "/api/v2/sessions/refresh", "/api/v1/webhooks/dispatch",
]
methods = ["GET", "POST", "PUT", "DELETE"]
statuses = [200, 200, 200, 201, 204, 400, 404, 503]
regions = ["us-east-1", "us-west-2", "eu-central-1", "ap-southeast-1"]

def gen(target_bytes: int) -> bytes:
    x = 0x9E3779B97F4A7C15
    buf = bytearray()
    seq = 0
    while len(buf) < target_bytes:
        x ^= (x << 13) & 0xFFFFFFFFFFFFFFFF
        x ^= (x >> 7)
        x ^= (x << 17) & 0xFFFFFFFFFFFFFFFF
        svc = services[x & 7]
        path = paths[(x >> 3) & 7]
        meth = methods[(x >> 6) & 3]
        st = statuses[(x >> 8) & 7]
        reg = regions[(x >> 11) & 3]
        lat_us = 120 + (x % 45000)
        sz = 64 + ((x >> 16) % 16384)
        uid = 100000 + ((x >> 20) % 900000)
        tid = f"{x:016x}{(seq * 0x517cc1b727220a95) & 0xFFFFFFFFFFFFFFFF:016x}"
        ts = 1797494400000 + seq * 17
        rec = (
            f'{{"ts":{ts},"seq":{seq},"svc":"{svc}","region":"{reg}",'
            f'"trace":"{tid}","method":"{meth}","path":"{path}?uid={uid}",'
            f'"status":{st},"latency_us":{lat_us},"bytes":{sz}}}\n'
        ).encode("ascii")
        buf.extend(rec)
        seq += 1
    return bytes(buf[:target_bytes])

for name, size in [
    ("kafka-4k.json", 4 << 10),
    ("kafka-16k.json", 16 << 10),
    ("kafka-64k.json", 64 << 10),
    ("kafka-1m.json", 1 << 20),
]:
    p = os.path.join(out_dir, name)
    if not os.path.exists(p) or os.path.getsize(p) != size:
        with open(p, "wb") as f:
            f.write(gen(size))
PY
fi
if [ "${SILESIA:-0}" = 1 ] && [ ! -f "$dir/silesia.tar" ]; then
  tmp=$(mktemp -d)
  if curl -fsSL --speed-limit 200000 --speed-time 10 -o "$tmp/silesia.zip" https://sun.aei.polsl.pl/~sdeor/corpus/silesia.zip; then
    mkdir "$tmp/s" && (cd "$tmp/s" && unzip -q ../silesia.zip)
  else
    curl -fsSL -o "$tmp/silesia-gh.zip" https://codeload.github.com/MiloszKrajewski/SilesiaCorpus/zip/refs/heads/master
    unzip -q "$tmp/silesia-gh.zip" -d "$tmp"
    mkdir "$tmp/s"
    for z in "$tmp"/SilesiaCorpus-master/*.zip; do unzip -q -o "$z" -d "$tmp/s"; done
  fi
  tar -C "$tmp/s" -cf "$dir/silesia.tar" .
  rm -rf "$tmp"
fi
ls -l "$dir"
