#!/usr/bin/env bash
# One command for the M15-T38 comparison, from the working machine to the benchmark host:
# extract the tree before A236 (c32f75b0e~1) and the A236 commit itself, sync both and the
# branch tree, build the harness on the host (wsq-bench and wsq-bench-onmsg for all three;
# ws-relay-bench for the branch), run the rounds inside one `quiet.sh run` window, fetch the
# raw lines and write the medians.
#
#   bench/results/websocket-pacing-2026-12-16/tools/run.sh [rounds]
#   bench/results/websocket-pacing-2026-12-16/tools/run.sh clean
#
# Env: HOST (root@192.168.1.3), KEY (~/.ssh/id_ed25519_llm51), DIR (/root/t38), ROUNDS (7),
# SECS (2), CONNS (32), SIZE (64), MSG (16384), SINK_US (200), CPUS (2-9), BASE (c32f75b0e~1),
# FEAT (c32f75b0e), RAW (raw: where this window's raw data and logs go, locally and on the
# host), ONLY (all: echo h1/h2/h3 + h1m + relay; h1m: only the like-for-like h1 control;
# echo: only the three echo protocols; relay: only the relay). `clean` removes DIR.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RES=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
HOST=${HOST:-root@192.168.1.3}
KEY=${KEY:-$HOME/.ssh/id_ed25519_llm51}
DIR=${DIR:-/root/t38}
ROUNDS=${1:-${ROUNDS:-7}}
RAW=${RAW:-raw}
ONLY=${ONLY:-all}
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

mkdir -p "$RES/$RAW"
echo "# local $HOST $COMMIT base $BASE_SHA feat $FEAT_SHA RAW $RAW ONLY $ONLY $(date -u +%FT%TZ)"
"${SSH[@]}" "df -h /; uptime; cat /proc/loadavg; systemctl is-active fit-llm.service qwen4.service 2>/dev/null; pgrep -c strata || true" >"$RES/$RAW/before.txt"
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
"${SSH[@]}" "COMMIT=$COMMIT BASE=$BASE_SHA FEAT=$FEAT_SHA DIR=$DIR RAW=$RAW ONLY=$ONLY ROUNDS=$ROUNDS SECS=$SECS CONNS=$CONNS SIZE=$SIZE MSG=$MSG SINK_US=$SINK_US CPUS=$CPUS \
  /root/akio-bench/quiet.sh run bash $ON_HOST/on-host.sh" 2>&1 | tee "$RES/$RAW/window.log"

rsync -az -e "$RSH" "$HOST:$DIR/$RAW/" "$RES/$RAW/"
"${SSH[@]}" "uname -sr; nproc; grep -m1 'model name' /proc/cpuinfo; cat /proc/loadavg" >"$RES/$RAW/env.txt"
"${SSH[@]}" "df -h /; uptime; cat /proc/loadavg; systemctl is-active fit-llm.service qwen4.service 2>/dev/null" >"$RES/$RAW/after.txt"
"$HERE/medians.py" "$RES/$RAW/ws.tsv" "$RES/$RAW/relay.tsv" | tee "$RES/$RAW/summary.md"
echo "# host build kept at $DIR for a rerun; remove it with $HERE/run.sh clean"
