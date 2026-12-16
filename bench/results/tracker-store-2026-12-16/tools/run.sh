#!/usr/bin/env bash
# One command for the M15-T36 comparison, from the working machine to the benchmark host:
# sync the branch and the tree before A285 (extracted from git at d6240cd62~1), build both
# on the host with the same tracker-bench.rs source, run the rounds inside one `quiet.sh run`
# window, fetch the raw lines and write the medians.
#
#   bench/results/tracker-store-2026-12-16/tools/run.sh [rounds]
#   bench/results/tracker-store-2026-12-16/tools/run.sh clean
#
# Env: HOST (root@192.168.1.3), KEY (~/.ssh/id_ed25519_llm51), DIR (/root/t36), ROUNDS (7),
# ANNOUNCES (200000), PEERS (200), CPUS (2-9), BASE_COMMIT (d6240cd62~1: the tree before
# A285). `clean` removes DIR.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RES=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
HOST=${HOST:-root@192.168.1.3}
KEY=${KEY:-$HOME/.ssh/id_ed25519_llm51}
DIR=${DIR:-/root/t36}
ROUNDS=${1:-${ROUNDS:-7}}
ANNOUNCES=${ANNOUNCES:-200000}
PEERS=${PEERS:-200}
CPUS=${CPUS:-2-9}
BASE_COMMIT=${BASE_COMMIT:-$(git -C "$ROOT" rev-parse 'd6240cd62~1')}
KH=/tmp/known_hosts_t36
SSH=(ssh -i "$KEY" -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$HOST")
RSH="ssh -i $KEY -o UserKnownHostsFile=$KH -o StrictHostKeyChecking=accept-new"
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD)
ON_HOST=$DIR/src-new/bench/results/tracker-store-2026-12-16/tools
EXCLUDES=(--exclude '/.git' --exclude '/target' --exclude '/.claude' --exclude '/fuzz' --exclude '/book' --exclude '/api')

if [ "${1:-}" = clean ]; then
  "${SSH[@]}" "rm -rf $DIR"
  echo "removed $DIR from $HOST"
  exit 0
fi

mkdir -p "$RES/raw"
echo "# local $HOST $COMMIT base $BASE_COMMIT $(date -u +%FT%TZ)"
"${SSH[@]}" "df -h /; uptime; cat /proc/loadavg; systemctl is-active fit-llm.service qwen4.service 2>/dev/null; pgrep -c strata || true" >"$RES/raw/before.txt"
TMP=$(mktemp -d)
git -C "$ROOT" archive "$BASE_COMMIT" | tar -x -C "$TMP"
"${SSH[@]}" "mkdir -p $DIR/src-base $DIR/src-new"
rsync -az --delete -e "$RSH" "${EXCLUDES[@]}" "$TMP/" "$HOST:$DIR/src-base/"
rsync -az --delete -e "$RSH" "${EXCLUDES[@]}" "$ROOT/" "$HOST:$DIR/src-new/"
rm -rf "$TMP"

"${SSH[@]}" "DIR=$DIR bash $ON_HOST/on-host-build.sh"
"${SSH[@]}" "COMMIT=$COMMIT BASE=$BASE_COMMIT DIR=$DIR ROUNDS=$ROUNDS ANNOUNCES=$ANNOUNCES PEERS=$PEERS CPUS=$CPUS \
  /root/akio-bench/quiet.sh run bash $ON_HOST/on-host.sh" 2>&1 | tee "$RES/raw/window.log"

rsync -az -e "$RSH" "$HOST:$DIR/raw/" "$RES/raw/"
"${SSH[@]}" "uname -sr; nproc; grep -m1 'model name' /proc/cpuinfo; cat /proc/loadavg" >"$RES/raw/env.txt"
"${SSH[@]}" "df -h /; uptime; cat /proc/loadavg; systemctl is-active fit-llm.service qwen4.service 2>/dev/null" >"$RES/raw/after.txt"
"$HERE/medians.py" "$RES/raw/bench.tsv" "$RES/raw/variants.tsv" | tee "$RES/raw/summary.md"
echo "# host build kept at $DIR for a rerun; remove it with $HERE/run.sh clean"
