#!/usr/bin/env bash
# One command for the M15-T28 comparison, from the working machine to the benchmark host:
# sync this worktree, build akio-webrtc's peer-config-bench example, run the rounds inside
# one `quiet.sh run` window, fetch the raw lines and write the medians.
#
#   bench/results/peer-config-2026-12-16/tools/run.sh [rounds]
#   bench/results/peer-config-2026-12-16/tools/run.sh clean
#
# Env: HOST (root@192.168.1.3), KEY (~/.ssh/id_ed25519_llm51), DIR (/root/t28), ROUNDS (7),
# PEERS (2000), SECS (2), CPUS (2-9). `clean` removes DIR.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RES=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
HOST=${HOST:-root@192.168.1.3}
KEY=${KEY:-$HOME/.ssh/id_ed25519_llm51}
DIR=${DIR:-/root/t28}
ROUNDS=${1:-${ROUNDS:-7}}
PEERS=${PEERS:-2000}
SECS=${SECS:-2}
CPUS=${CPUS:-2-9}
KH=/tmp/known_hosts_t28
SSH=(ssh -i "$KEY" -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$HOST")
RSH="ssh -i $KEY -o UserKnownHostsFile=$KH -o StrictHostKeyChecking=accept-new"
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD)
ON_HOST=$DIR/src/bench/results/peer-config-2026-12-16/tools
EXCLUDES=(--exclude '/.git' --exclude '/target' --exclude '/.claude' --exclude '/fuzz' --exclude '/book' --exclude '/api')

if [ "${1:-}" = clean ]; then
  "${SSH[@]}" "rm -rf $DIR"
  echo "removed $DIR from $HOST"
  exit 0
fi

mkdir -p "$RES/raw"
echo "# local $HOST $COMMIT $(date -u +%FT%TZ)"
"${SSH[@]}" "df -h /; uptime; cat /proc/loadavg; systemctl is-active fit-llm.service qwen4.service 2>/dev/null; pgrep -c strata || true" >"$RES/raw/before.txt"
"${SSH[@]}" "mkdir -p $DIR/src"
rsync -az --delete -e "$RSH" "${EXCLUDES[@]}" "$ROOT/" "$HOST:$DIR/src/"

"${SSH[@]}" "set -e; source /root/.cargo/env; cd $DIR/src; CARGO_TARGET_DIR=$DIR/target flock -s /root/bench.lock cargo build --release -p akio-webrtc --example peer-config-bench"
"${SSH[@]}" "COMMIT=$COMMIT DIR=$DIR ROUNDS=$ROUNDS PEERS=$PEERS SECS=$SECS CPUS=$CPUS \
  /root/akio-bench/quiet.sh run bash $ON_HOST/on-host.sh" 2>&1 | tee "$RES/raw/window.log"

rsync -az -e "$RSH" "$HOST:$DIR/raw/" "$RES/raw/"
"${SSH[@]}" "uname -sr; nproc; grep -m1 'model name' /proc/cpuinfo; cat /proc/loadavg" >"$RES/raw/env.txt"
"${SSH[@]}" "df -h /; uptime; cat /proc/loadavg; systemctl is-active fit-llm.service qwen4.service 2>/dev/null" >"$RES/raw/after.txt"
"$HERE/medians.py" "$RES/raw/runs.tsv" | tee "$RES/raw/summary.md"
echo "# host build kept at $DIR for a rerun; remove it with $HERE/run.sh clean"
