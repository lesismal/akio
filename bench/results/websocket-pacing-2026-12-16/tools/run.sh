#!/usr/bin/env bash
# One command for the M15-T38 comparison, from the working machine to the benchmark host:
# extract the tree before A236 (c32f75b0e~1) and the A236 commit itself, sync both and the
# branch tree, build the harness on the host (wsq-bench for all three; ws-relay-bench for the
# branch), run the rounds inside one `quiet.sh run` window, fetch the raw lines and write the
# medians.
#
#   bench/results/websocket-pacing-2026-12-16/tools/run.sh [rounds]
#   bench/results/websocket-pacing-2026-12-16/tools/run.sh clean
#
# Env: HOST (root@192.168.1.3), KEY (~/.ssh/id_ed25519_llm51), DIR (/root/t38), ROUNDS (7),
# SECS (2), CONNS (32), SIZE (64), MSG (16384), SINK_US (200), CPUS (2-9), BASE (c32f75b0e~1),
# FEAT (c32f75b0e). `clean` removes DIR.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RES=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
HOST=${HOST:-root@192.168.1.3}
KEY=${KEY:-$HOME/.ssh/id_ed25519_llm51}
DIR=${DIR:-/root/t38}
ROUNDS=${1:-${ROUNDS:-7}}
SECS=${SECS:-2}
CONNS=${CONNS:-32}
SIZE=${SIZE:-64}
MSG=${MSG:-16384}
SINK_US=${SINK_US:-200}
CPUS=${CPUS:-2-9}
BASE=${BASE:-c32f75b0e~1}
FEAT=${FEAT:-c32f75b0e}
BASE_SHA=$(git -C "$ROOT" rev-parse "$BASE")
FEAT_SHA=$(git -C "$ROOT" rev-parse "$FEAT")
KH=/tmp/known_hosts_t38
SSH=(ssh -i "$KEY" -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$HOST")
RSH="ssh -i $KEY -o UserKnownHostsFile=$KH -o StrictHostKeyChecking=accept-new"
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD)
ON_HOST=$DIR/src-cur/bench/results/websocket-pacing-2026-12-16/tools
EXCLUDES=(--exclude '/.git' --exclude '/target' --exclude '/.claude' --exclude '/fuzz' --exclude '/book' --exclude '/api')

if [ "${1:-}" = clean ]; then
  "${SSH[@]}" "rm -rf $DIR"
  echo "removed $DIR from $HOST"
  exit 0
fi

mkdir -p "$RES/raw"
echo "# local $HOST $COMMIT base $BASE_SHA feat $FEAT_SHA $(date -u +%FT%TZ)"
"${SSH[@]}" "df -h /; uptime; cat /proc/loadavg; systemctl is-active fit-llm.service qwen4.service 2>/dev/null; pgrep -c strata || true" >"$RES/raw/before.txt"
TMP=$(mktemp -d)
mkdir -p "$TMP/base" "$TMP/feat"
git -C "$ROOT" archive "$BASE_SHA" | tar -x -C "$TMP/base"
git -C "$ROOT" archive "$FEAT_SHA" | tar -x -C "$TMP/feat"
"${SSH[@]}" "mkdir -p $DIR/src-base $DIR/src-feat $DIR/src-cur"
rsync -az --delete -e "$RSH" "${EXCLUDES[@]}" "$TMP/base/" "$HOST:$DIR/src-base/"
rsync -az --delete -e "$RSH" "${EXCLUDES[@]}" "$TMP/feat/" "$HOST:$DIR/src-feat/"
rsync -az --delete -e "$RSH" "${EXCLUDES[@]}" "$ROOT/" "$HOST:$DIR/src-cur/"
rm -rf "$TMP"

"${SSH[@]}" "DIR=$DIR bash $ON_HOST/on-host-build.sh"
"${SSH[@]}" "COMMIT=$COMMIT BASE=$BASE_SHA FEAT=$FEAT_SHA DIR=$DIR ROUNDS=$ROUNDS SECS=$SECS CONNS=$CONNS SIZE=$SIZE MSG=$MSG SINK_US=$SINK_US CPUS=$CPUS \
  /root/akio-bench/quiet.sh run bash $ON_HOST/on-host.sh" 2>&1 | tee "$RES/raw/window.log"

rsync -az -e "$RSH" "$HOST:$DIR/raw/" "$RES/raw/"
"${SSH[@]}" "uname -sr; nproc; grep -m1 'model name' /proc/cpuinfo; cat /proc/loadavg" >"$RES/raw/env.txt"
"${SSH[@]}" "df -h /; uptime; cat /proc/loadavg; systemctl is-active fit-llm.service qwen4.service 2>/dev/null" >"$RES/raw/after.txt"
"$HERE/medians.py" "$RES/raw/ws.tsv" "$RES/raw/relay.tsv" | tee "$RES/raw/summary.md"
echo "# host build kept at $DIR for a rerun; remove it with $HERE/run.sh clean"
