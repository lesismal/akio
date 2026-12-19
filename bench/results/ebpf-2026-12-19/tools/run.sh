#!/usr/bin/env bash
# M15-T19 eBPF acceleration tuning on gpu51 (Linux 7.0, root):
#   bench/results/ebpf-2026-12-19/tools/run.sh [rounds]
#   bench/results/ebpf-2026-12-19/tools/run.sh fetch
#   bench/results/ebpf-2026-12-19/tools/run.sh clean
#
# One window under quiet.sh: base (main before the tuning patch) and cur (the branch)
# alternate in every round. Workspace builds are under the shared /root/bench.lock.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RES=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
HOST=${HOST:-root@192.168.1.3}
KEY=${KEY:-$HOME/.ssh/id_ed25519_llm51}
DIR=${DIR:-/root/m15-t19}
ROUNDS=${ROUNDS:-5}
SECS=${SECS:-2}
BASE=${BASE:-dd1bf4fcfc17b9608fea94d05defd7532e5be911}
RAW=${RAW:-raw}
KH=/tmp/known_hosts_t19
SSH=(ssh -i "$KEY" -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$HOST")
RSH="ssh -i $KEY -o UserKnownHostsFile=$KH -o StrictHostKeyChecking=accept-new"
EXCLUDES=(--exclude '/.git' --exclude '/target' --exclude '/.claude' --exclude '/fuzz' --exclude '/book' --exclude '/api')

fetch() {
  mkdir -p "$RES/$RAW"
  rsync -az --delete --exclude before.txt --exclude after.txt --exclude summary.md \
    -e "$RSH" "$HOST:$DIR/raw/" "$RES/$RAW/"
  if [ -f "$RES/$RAW/rows.tsv" ]; then
    python3 "$HERE/medians.py" "$RES/$RAW/rows.tsv" >"$RES/$RAW/summary.md" || true
  fi
  echo "# raw in $RES/$RAW"
}

if [ "${1:-}" = clean ]; then
  "${SSH[@]}" "rm -rf $DIR"
  echo "removed $DIR from $HOST"
  exit 0
fi
if [ "${1:-}" = fetch ]; then
  fetch
  exit 0
fi
if [ "${1:-}" = build ]; then
  ROUNDS=0
else
  ROUNDS=${1:-$ROUNDS}
fi

BASE_SHA=$(git -C "$ROOT" rev-parse "$BASE")
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD)
CUR_SHA=$(git -C "$ROOT" rev-parse HEAD)
echo "# $HOST $COMMIT base $BASE_SHA rounds $ROUNDS secs $SECS $(date -u +%FT%TZ)"

"${SSH[@]}" "mkdir -p $DIR/src-base $DIR/src-cur $DIR/bin $DIR/raw $DIR/tools"
mkdir -p "$RES/$RAW"
if [ "$ROUNDS" != 0 ] || [ ! -f "$RES/$RAW/before.txt" ]; then
  "${SSH[@]}" "df -h /; free -h; uptime; cat /proc/loadavg; systemctl is-active fit-llm.service qwen4.service 2>/dev/null; pgrep -c strata || true" >"$RES/$RAW/before.txt"
fi

TMP=$(mktemp -d)
mkdir -p "$TMP/base"
git -C "$ROOT" archive "$BASE_SHA" | tar -x -C "$TMP/base"
rsync -az --delete -e "$RSH" "${EXCLUDES[@]}" "$TMP/base/" "$HOST:$DIR/src-base/"
rsync -az --delete -e "$RSH" "${EXCLUDES[@]}" "$ROOT/" "$HOST:$DIR/src-cur/"
rm -rf "$TMP"
rsync -az -e "$RSH" "$HERE/" "$HOST:$DIR/tools/"
"${SSH[@]}" "DIR=$DIR bash $DIR/tools/on-host-build.sh"

if [ "$ROUNDS" != 0 ]; then
  "${SSH[@]}" "rm -rf $DIR/raw; mkdir -p $DIR/raw"
  "${SSH[@]}" "printf '%s\n' '$BASE_SHA' > $DIR/raw/base.sha; printf '%s\n' '$CUR_SHA' > $DIR/raw/cur.sha"
  # quiet.sh restores the host baseline after CMD; its final docker start can return non-zero
  # for a baseline container that no longer exists. The marker written by driver.sh decides
  # whether the window completed.
  "${SSH[@]}" "DIR=$DIR RAW=$DIR/raw ROUNDS=$ROUNDS SECS=$SECS bash -c '/root/akio-bench/quiet.sh run bash $DIR/tools/driver.sh; rc=\$?; test -f $DIR/raw/ALLDONE || exit \$rc'" || true
  if [ "${PROGSTATS:-0}" = 1 ]; then
    "${SSH[@]}" "DIR=$DIR RAW=$DIR/raw bash -c '/root/akio-bench/quiet.sh run bash $DIR/tools/progstats.sh; rc=\$?; test -f $DIR/raw/PROGSTATS_DONE || exit \$rc'" || true
  fi
  fetch
  if "${SSH[@]}" "test -f $DIR/raw/ALLDONE"; then echo "# ALLDONE"; else echo "# window incomplete (see $RES/$RAW)"; fi
  if [ "${PROGSTATS:-0}" = 1 ]; then
    if "${SSH[@]}" "test -f $DIR/raw/PROGSTATS_DONE"; then echo "# PROGSTATS_DONE"; else echo "# progstats incomplete"; fi
  fi
fi

"${SSH[@]}" "df -h /; uptime; cat /proc/loadavg; systemctl is-active fit-llm.service qwen4.service 2>/dev/null; ls /root/akio-bench/quiet.state 2>/dev/null || true" >"$RES/$RAW/after.txt"
echo "# host build kept at $DIR; run $HERE/run.sh clean when done"
