#!/usr/bin/env bash
# One command for the M15-T12 HTTP/1 client comparison, from the working machine to the
# benchmark host: sync this worktree, build there into one target dir, run both concurrency
# levels inside one `quiet.sh run` window, and fetch the raw rows and logs.
#
#   bench/results/http1-client-2026-12-10/tools/run.sh [rounds] [secs]
#   bench/results/http1-client-2026-12-10/tools/run.sh clean
#
# Only run it with the lead's window: docs/rules.md rule 17, one session at a time on the bench
# host. The numbers go into docs/BENCHMARKS.md only from a run of this script on this host.
#
# Env: HOST (default root@192.168.1.3), KEY (~/.ssh/id_ed25519_llm51), DIR (/root/t12),
# ROUNDS (5), SECS (5), CTHREADS (2), CONCS ("64 8"). `clean` removes DIR from the host.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RES=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
HOST=${HOST:-root@192.168.1.3}
KEY=${KEY:-$HOME/.ssh/id_ed25519_llm51}
DIR=${DIR:-/root/t12}
ROUNDS=${1:-${ROUNDS:-5}}
SECS=${2:-${SECS:-5}}
CTHREADS=${CTHREADS:-2}
CONCS=${CONCS:-"64 8"}
KH=/tmp/known_hosts_t12
SSH=(ssh -i "$KEY" -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$HOST")
RSH="ssh -i $KEY -o UserKnownHostsFile=$KH -o StrictHostKeyChecking=accept-new"
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD)
ON_HOST=$DIR/src/bench/results/http1-client-2026-12-10/tools

if [ "${1:-}" = clean ]; then
  "${SSH[@]}" "rm -rf $DIR"
  echo "removed $DIR from $HOST"
  exit 0
fi

mkdir -p "$RES/raw"
echo "# local $HOST $COMMIT $(date -u +%FT%TZ)"
# 1. The worktree (the bench-ref clients need their pinned Cargo.lock too).
"${SSH[@]}" "mkdir -p $DIR/src"
rsync -az --delete -e "$RSH" \
  --exclude '/.git' --exclude '/target' --exclude '/.claude' \
  --exclude '/fuzz' --exclude '/book' --exclude '/api' \
  "$ROOT/" "$HOST:$DIR/src/"

# 2. Build: one target dir, under the bench lock shared so a queued quiet.sh run goes first.
"${SSH[@]}" "DIR=$DIR bash $ON_HOST/on-host-build.sh"

# 3. Both concurrency levels in one quiet window; the log keeps every round's raw line and load.
"${SSH[@]}" "COMMIT=$COMMIT DIR=$DIR ROUNDS=$ROUNDS SECS=$SECS CTHREADS=$CTHREADS CONCS='$CONCS' \
  /root/akio-bench/quiet.sh run bash $ON_HOST/on-host.sh" 2>&1 | tee "$RES/raw/run.log"

# 4. Fetch the rows and per-case logs.
rsync -az -e "$RSH" "$HOST:$DIR/raw-*.tsv" "$HOST:$DIR/run-*.log" "$RES/raw/"
"${SSH[@]}" "uname -sr; nproc; grep -m1 'model name' /proc/cpuinfo; cat /proc/loadavg; df -h / | tail -1" \
  >"$RES/raw/env.txt"
echo "# env: $(tr '\n' ' ' <"$RES/raw/env.txt")"

# 5. The table the numbers will be read from; FAILED means the window was dirty, run it again.
"$ROOT/tools/bench/summarize.py" "$RES"/raw/raw-*.tsv >"$RES/raw/summary.md"
cat "$RES/raw/summary.md"
if grep -q FAILED "$RES"/raw/raw-*.tsv; then
  echo "WARNING: a row is FAILED (a client failed or a run hit noise): run the window again" >&2
fi
echo "# host build kept at $DIR for a rerun; remove it with $HERE/run.sh clean"
