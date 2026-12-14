#!/usr/bin/env bash
# One command for the M15-T08 streamed bodies & linked backpressure benchmark (ADR-101), from
# the working machine to the benchmark host:
#   1. Syncs HEAD plus git-archive snapshots of 60547435e^ (base) and 60547435e (ADR-101)
#      into a single remote directory ($DIR, default /root/t08).
#   2. Builds client-bench + http-bench for base & adr101, and stream-relay-bench for HEAD,
#      holding /root/bench.lock shared.
#   3. Runs both the ADR-101 regression A/B (client-bench + h2c) and the proxy-style relay
#      comparison (whole vs stream-len vs stream-chunked, upload / download / slow-consumer)
#      in a single `/root/akio-bench/quiet.sh run` window.
#   4. Fetches raw TSVs, logs, and env.txt into bench/results/stream-bodies-2026-12-14/raw/.
#
#   bench/results/stream-bodies-2026-12-14/tools/run.sh [rounds] [secs]
#   bench/results/stream-bodies-2026-12-14/tools/run.sh clean
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RES=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
HOST=${HOST:-root@192.168.1.3}
KEY=${KEY:-$HOME/.ssh/id_ed25519_llm51}
DIR=${DIR:-/root/t08}
ROUNDS=${1:-${ROUNDS:-5}}
SECS=${2:-${SECS:-5}}
KH=/tmp/known_hosts_t08
SSH=(ssh -i "$KEY" -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$HOST")
RSH="ssh -i $KEY -o UserKnownHostsFile=$KH -o StrictHostKeyChecking=accept-new"
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD)
ADR101_COMMIT=60547435e
BASE_COMMIT=60547435e^
ON_HOST=$DIR/src/bench/results/stream-bodies-2026-12-14/tools

if [ "${1:-}" = clean ]; then
  "${SSH[@]}" "rm -rf $DIR"
  echo "removed $DIR from $HOST"
  exit 0
fi

mkdir -p "$RES/raw"
echo "# local $HOST $COMMIT $(date -u +%FT%TZ)"

# 1. Sync HEAD worktree + archive snapshots of base and ADR-101 commits.
"${SSH[@]}" "mkdir -p $DIR/src $DIR/base $DIR/adr101"
rsync -az --delete -e "$RSH" \
  --exclude '/.git' --exclude '/target' --exclude '/.claude' \
  --exclude '/fuzz' --exclude '/book' --exclude '/api' \
  "$ROOT/" "$HOST:$DIR/src/"

if ! "${SSH[@]}" "test -f $DIR/base/Cargo.toml"; then
  git -C "$ROOT" archive "$BASE_COMMIT" | gzip -1 | "${SSH[@]}" "tar -xzf - -C $DIR/base"
fi
if ! "${SSH[@]}" "test -f $DIR/adr101/Cargo.toml"; then
  git -C "$ROOT" archive "$ADR101_COMMIT" | gzip -1 | "${SSH[@]}" "tar -xzf - -C $DIR/adr101"
fi

# 2. Build all binaries under shared bench lock.
"${SSH[@]}" "DIR=$DIR bash $ON_HOST/on-host-build.sh"

# 3. Run measurements in one quiet window.
"${SSH[@]}" "COMMIT=$COMMIT DIR=$DIR ROUNDS=$ROUNDS SECS=$SECS \
  /root/akio-bench/quiet.sh run bash $ON_HOST/on-host.sh" 2>&1 | tee "$RES/raw/run.log"

# 4. Fetch raw TSVs and logs.
rsync -az -e "$RSH" "$HOST:$DIR/raw-*.tsv" "$HOST:$DIR/run-*.log" "$RES/raw/"
"${SSH[@]}" "uname -sr; nproc; grep -m1 'model name' /proc/cpuinfo; cat /proc/loadavg; df -h / | tail -1" \
  >"$RES/raw/env.txt"
echo "# env: $(tr '\n' ' ' <"$RES/raw/env.txt")"
echo "# host dir kept at $DIR for inspection/rerun; remove with $HERE/run.sh clean"
