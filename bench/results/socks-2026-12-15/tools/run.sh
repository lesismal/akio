#!/usr/bin/env bash
# One command for the M15-T18 (akio-socks) same-run before/after A/B benchmark suite on gpu51:
# syncs this worktree (after) and base `main`'s `crates/akio-socks/src` + `crates/akio-core/src`
# with the exact same `crates/akio-socks/examples/socks-bench.rs` harness (before), builds both
# binaries in isolated target dirs under `flock -s /root/bench.lock`, runs alternating rounds
# inside one `/root/akio-bench/quiet.sh run` window with SMT-safe CPU pinning (proxy on 0-3,
# siblings 8-11 idle; upstream + client on 4-7,12-15), and fetches raw TSV rows, environment
# snapshot, and logs.
#
#   bench/results/socks-2026-12-15/tools/run.sh [rounds] [secs]
#   bench/results/socks-2026-12-15/tools/run.sh clean
#
# Only run it with the lead's window: docs/rules.md rule 17, one session at a time on the bench
# host. Numbers go into docs/BENCHMARKS.md only from a run of this script on gpu51.
#
# Env: HOST (default root@192.168.1.3), KEY (~/.ssh/id_ed25519_llm51), DIR (/root/t18),
# ROUNDS (5), SECS (3), BASE_REF (default merge-base of HEAD and main).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RES=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
HOST=${HOST:-root@192.168.1.3}
KEY=${KEY:-$HOME/.ssh/id_ed25519_llm51}
DIR=${DIR:-/root/t18}
ROUNDS=${1:-${ROUNDS:-5}}
SECS=${2:-${SECS:-3}}
KH=/tmp/known_hosts_t18
SSH=(ssh -i "$KEY" -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$HOST")
RSH="ssh -i $KEY -o UserKnownHostsFile=$KH -o StrictHostKeyChecking=accept-new"
BASE_REF=${BASE_REF:-$(git -C "$ROOT" merge-base HEAD main)}
BASE_COMMIT=$(git -C "$ROOT" rev-parse --short "$BASE_REF")
HEAD_COMMIT=$(git -C "$ROOT" rev-parse --short HEAD)
ON_HOST=$DIR/src-after/bench/results/socks-2026-12-15/tools

if [ "${1:-}" = clean ]; then
  "${SSH[@]}" "rm -rf $DIR"
  echo "removed $DIR from $HOST"
  exit 0
fi

mkdir -p "$RES/raw"
echo "# local $HOST base=$BASE_COMMIT head=$HEAD_COMMIT $(date -u +%FT%TZ)"

# 1. Sync worktree (`src-after`) and materialize `src-before` with BASE_REF's
#    `crates/akio-socks/src` and `crates/akio-core/src` so both binaries compile the exact
#    same `examples/socks-bench.rs` harness.
"${SSH[@]}" "mkdir -p $DIR/src-after $DIR/bin && df -h / | tail -1"
rsync -az --delete -e "$RSH" \
  --exclude '/.git' --exclude '/target' --exclude '/.claude' \
  --exclude '/fuzz' --exclude '/book' --exclude '/api' \
  "$ROOT/" "$HOST:$DIR/src-after/"

"${SSH[@]}" "rm -rf $DIR/src-before && cp -a $DIR/src-after $DIR/src-before && rm -rf $DIR/src-before/crates/akio-socks/src $DIR/src-before/crates/akio-core/src"
git -C "$ROOT" archive "$BASE_REF" -- crates/akio-socks/src crates/akio-core/src \
  | "${SSH[@]}" "tar -xf - -C $DIR/src-before"

# 2. Build both binaries in isolated target dirs under the shared bench lock.
"${SSH[@]}" "DIR=$DIR bash $ON_HOST/on-host-build.sh"

# 3. Run alternating before/after rounds inside one quiet.sh window.
"${SSH[@]}" "BASE_COMMIT=$BASE_COMMIT HEAD_COMMIT=$HEAD_COMMIT DIR=$DIR ROUNDS=$ROUNDS SECS=$SECS \
  /root/akio-bench/quiet.sh run bash $ON_HOST/on-host.sh" 2>&1 | tee "$RES/raw/run.log"

# 4. Fetch raw TSV rows and host environment snapshot.
rsync -az -e "$RSH" "$HOST:$DIR/rows.tsv" "$RES/raw/"
"${SSH[@]}" "source /root/.cargo/env; uname -sr; nproc; grep -m1 'model name' /proc/cpuinfo; rustc --version; cat /proc/loadavg; df -h / | tail -1" \
  >"$RES/raw/env.txt"
echo "# env: $(tr '\n' ' ' <"$RES/raw/env.txt")"

# 5. Summarize medians and before/after ratios.
"$ROOT/tools/bench/summarize.py" "$RES/raw/rows.tsv" >"$RES/raw/summary.md"
cat "$RES/raw/summary.md"
python3 - "$RES/raw/rows.tsv" <<'PY' | tee -a "$RES/raw/summary.md"
import statistics, sys
from collections import OrderedDict

data = OrderedDict()
for line in open(sys.argv[1]):
    parts = line.rstrip("\n").split("\t")
    if len(parts) != 5:
        continue
    suite, case, var, rnd, val = parts
    try:
        v = float(val)
    except ValueError:
        continue
    data.setdefault((suite, case), {}).setdefault(var, {})[int(rnd)] = v

print("\n### Ratios (after / before)\n")
print("| suite | case | before median | after median | after / before | per-round range |")
print("|---|---|---:|---:|---:|---|")
for (suite, case), by_var in data.items():
    b_map = by_var.get("before", {})
    a_map = by_var.get("after", {})
    if not b_map or not a_map:
        continue
    bm = statistics.median(b_map.values())
    am = statistics.median(a_map.values())
    ratios = [a_map[r] / b_map[r] for r in sorted(set(b_map) & set(a_map)) if b_map[r] > 0]
    rng = f"{min(ratios):.3f}–{max(ratios):.3f}" if ratios else ""
    ratio_str = f"{am / bm:.3f}×" if bm > 0 else "n/a"
    print(f"| {suite} | {case} | {bm:,.2f} | {am:,.2f} | {ratio_str} | {rng} |")
PY
if grep -q FAILED "$RES/raw/rows.tsv"; then
  echo "WARNING: a row is FAILED: inspect $RES/raw/run.log and rerun" >&2
fi
echo "# host build kept at $DIR for a rerun; remove it with $HERE/run.sh clean"
