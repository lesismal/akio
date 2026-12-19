#!/usr/bin/env bash
# M15-T56: same-run gpu51 comparison of KCP bulk/echo against main and kcp-go v5.
#
#   bench/results/kcp-fec-2026-12-19/tools/run.sh [rounds]
#   bench/results/kcp-fec-2026-12-19/tools/run.sh clean
#
# Runs inside one /root/akio-bench/quiet.sh window. Records every run's stdout and the
# host-wide UDP RcvbufErrors delta around it.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RES=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
HOST=${HOST:-root@192.168.1.3}
KEY=${KEY:-$HOME/.ssh/id_ed25519_llm51}
KH=${KH:-/tmp/known_hosts_t56}
DIR=${DIR:-/root/m15-t56}
ROUNDS=${1:-${ROUNDS:-5}}
ECHO_SECS=${ECHO_SECS:-5}
MB=${MB:-512}
BASE=${BASE:-main}
BASE_SHA=$(git -C "$ROOT" rev-parse "$BASE")
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD)
SSH=(ssh -i "$KEY" -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$HOST")
RSH="ssh -i $KEY -o UserKnownHostsFile=$KH -o StrictHostKeyChecking=accept-new"
ON_HOST=$DIR/src-cur/bench/results/kcp-fec-2026-12-19/tools
EXCLUDES=(--exclude '/.git' --exclude '/target' --exclude '/.claude' --exclude '/fuzz' --exclude '/book' --exclude '/api' --exclude '/.wd2law')

if [ "${1:-}" = clean ]; then
  "${SSH[@]}" "rm -rf $DIR"
  mkdir -p "$RES/raw"
  "${SSH[@]}" "df -h /; uptime; cat /proc/loadavg; test -e /root/akio-bench/quiet.state && echo quiet-state-present || echo quiet-state-absent; systemctl is-active fit-llm.service qwen4.service 2>/dev/null || true" >"$RES/raw/host-after-clean.txt"
  echo "removed $DIR from $HOST"
  exit 0
fi

mkdir -p "$RES/raw"
echo "# local $HOST $COMMIT base $BASE_SHA $(date -u +%FT%TZ) rounds $ROUNDS echo_secs $ECHO_SECS mb $MB"
"${SSH[@]}" "uname -sr; nproc; grep -m1 'model name' /proc/cpuinfo; free -h; cat /proc/loadavg; sysctl net.core.rmem_default net.core.rmem_max net.core.wmem_default net.core.wmem_max 2>/dev/null; ulimit -Hn; lscpu | grep -E '^Flags:' | head -1; go version; test -e /root/akio-bench/quiet.state && echo quiet-state-present || echo quiet-state-absent" >"$RES/raw/before.txt"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/base"
git -C "$ROOT" archive "$BASE_SHA" | tar -x -C "$tmp/base"
"${SSH[@]}" "mkdir -p $DIR/src-base $DIR/src-cur $DIR/raw"
rsync -az --delete -e "$RSH" "${EXCLUDES[@]}" "$tmp/base/" "$HOST:$DIR/src-base/"
rsync -az --delete -e "$RSH" "${EXCLUDES[@]}" "$ROOT/" "$HOST:$DIR/src-cur/"

"${SSH[@]}" "DIR=$DIR bash $ON_HOST/on-host-build.sh"
"${SSH[@]}" "DIR=$DIR COMMIT=$COMMIT ROUNDS=$ROUNDS ECHO_SECS=$ECHO_SECS MB=$MB \
  /root/akio-bench/quiet.sh run bash $ON_HOST/on-host.sh" 2>&1 | tee "$RES/raw/window.log"

rsync -az --delete --exclude before.txt --exclude after.txt --exclude window.log \
  -e "$RSH" "$HOST:$DIR/raw/" "$RES/raw/"
"${SSH[@]}" "df -h /; uptime; cat /proc/loadavg; systemctl is-active fit-llm.service qwen4.service 2>/dev/null || true" >"$RES/raw/after.txt"
python3 "$HERE/medians.py" "$RES/raw" | tee "$RES/raw/summary.md"
echo "# host build kept at $DIR for a rerun; remove it with $HERE/run.sh clean"
