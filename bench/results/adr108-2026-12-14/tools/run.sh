#!/usr/bin/env bash
# One command for the M15-T09 (ADR-108) benchmark suite, from the working machine to the
# benchmark host: sync this worktree, build there into one target dir, run every alternating-round
# A/B case inside one `quiet.sh run` window, and fetch the raw TSV rows and logs.
#
#   bench/results/adr108-2026-12-14/tools/run.sh [rounds] [secs]
#   bench/results/adr108-2026-12-14/tools/run.sh clean
#
# Only run it with the lead's window: docs/rules.md rule 17, one session at a time on the bench
# host. The numbers go into docs/BENCHMARKS.md only from a run of this script on this host.
#
# Env: HOST (default root@192.168.1.3), KEY (~/.ssh/id_ed25519_llm51), DIR (/root/t09),
# ROUNDS (5), SECS (3). `clean` removes DIR from the host (rule 19).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RES=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
HOST=${HOST:-root@192.168.1.3}
KEY=${KEY:-$HOME/.ssh/id_ed25519_llm51}
DIR=${DIR:-/root/t09}
ROUNDS=${1:-${ROUNDS:-5}}
SECS=${2:-${SECS:-3}}
KH=/tmp/known_hosts_t09
SSH=(ssh -i "$KEY" -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$HOST")
RSH="ssh -i $KEY -o UserKnownHostsFile=$KH -o StrictHostKeyChecking=accept-new"
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD)
ON_HOST=$DIR/src/bench/results/adr108-2026-12-14/tools

if [ "${1:-}" = clean ]; then
  "${SSH[@]}" "rm -rf $DIR"
  echo "removed $DIR from $HOST"
  exit 0
fi

mkdir -p "$RES/raw"
echo "# local $HOST $COMMIT $(date -u +%FT%TZ)"

# 1. Sync worktree.
"${SSH[@]}" "mkdir -p $DIR/src && df -h / | tail -1"
rsync -az --delete -e "$RSH" \
  --exclude '/.git' --exclude '/target' --exclude '/.claude' \
  --exclude '/fuzz' --exclude '/book' --exclude '/api' \
  "$ROOT/" "$HOST:$DIR/src/"

# 2. Build: one target dir, under the bench lock shared so a queued quiet.sh run goes first.
"${SSH[@]}" "DIR=$DIR bash $ON_HOST/on-host-build.sh"

# 3. All A/B suites in one quiet window; the log keeps every round's raw output and load.
"${SSH[@]}" "COMMIT=$COMMIT DIR=$DIR ROUNDS=$ROUNDS SECS=$SECS \
  /root/akio-bench/quiet.sh run bash $ON_HOST/on-host.sh" 2>&1 | tee "$RES/raw/run.log"

# 4. Fetch the rows and host environment snapshot.
rsync -az -e "$RSH" "$HOST:$DIR/rows.tsv" "$RES/raw/"
"${SSH[@]}" "uname -sr; nproc; grep -m1 'model name' /proc/cpuinfo; cat /proc/loadavg; df -h / | tail -1" \
  >"$RES/raw/env.txt"
echo "# env: $(tr '\n' ' ' <"$RES/raw/env.txt")"

# 5. Median table; FAILED means a case failed or hit noise.
"$ROOT/tools/bench/summarize.py" "$RES/raw/rows.tsv" >"$RES/raw/summary.md"
cat "$RES/raw/summary.md"
if grep -q FAILED "$RES/raw/rows.tsv"; then
  echo "WARNING: a row is FAILED: inspect $RES/raw/run.log and rerun" >&2
fi
echo "# host build kept at $DIR for a rerun; remove it with $HERE/run.sh clean"
