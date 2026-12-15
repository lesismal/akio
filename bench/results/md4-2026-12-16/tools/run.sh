#!/usr/bin/env bash
# One command for the M15-T30 MD4 comparison, from the working machine to the benchmark
# host: sync this worktree, build akio-crypto's md4-bench example and the OpenSSL reference,
# run the rounds inside one `quiet.sh run` window, fetch the raw lines and write the medians.
#
#   bench/results/md4-2026-12-16/tools/run.sh [rounds]
#   bench/results/md4-2026-12-16/tools/run.sh clean
#
# Env: HOST (root@192.168.1.3), KEY (~/.ssh/id_ed25519_llm51), DIR (/root/m30), ROUNDS (7),
# MS (300), CPUS (2-9). `clean` removes DIR.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RES=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
HOST=${HOST:-root@192.168.1.3}
KEY=${KEY:-$HOME/.ssh/id_ed25519_llm51}
DIR=${DIR:-/root/m30}
ROUNDS=${1:-${ROUNDS:-7}}
CPUS=${CPUS:-2-9}
MS=${MS:-300}
KH=/tmp/known_hosts_t30
SSH=(ssh -i "$KEY" -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$HOST")
RSH="ssh -i $KEY -o UserKnownHostsFile=$KH -o StrictHostKeyChecking=accept-new"
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD)
ON_HOST=$DIR/src/bench/results/md4-2026-12-16/tools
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

"${SSH[@]}" "DIR=$DIR bash $ON_HOST/on-host-build.sh"
"${SSH[@]}" "COMMIT=$COMMIT DIR=$DIR ROUNDS=$ROUNDS MS=$MS CPUS=$CPUS \
  /root/akio-bench/quiet.sh run bash $ON_HOST/on-host.sh" 2>&1 | tee "$RES/raw/window.log"

rsync -az -e "$RSH" "$HOST:$DIR/raw/" "$RES/raw/"
rsync -az -e "$RSH" "$HOST:$DIR/akio-check.txt" "$HOST:$DIR/openssl-check.txt" "$RES/raw/"
"${SSH[@]}" "uname -sr; nproc; grep -m1 'model name' /proc/cpuinfo; cat /proc/loadavg" >"$RES/raw/env.txt"
"${SSH[@]}" "df -h /; uptime; cat /proc/loadavg; systemctl is-active fit-llm.service qwen4.service 2>/dev/null" >"$RES/raw/after.txt"
"$HERE/medians.py" "$RES/raw/runs.tsv" | tee "$RES/raw/summary.md"
echo "# host build kept at $DIR for a rerun; remove it with $HERE/run.sh clean"
