#!/usr/bin/env bash
# One command for the M15-T22 SRTP comparison, from the working machine to the benchmark host:
# sync this worktree, build both sides there (akio's srtp_into_bench and libsrtp's bench), run
# the rounds inside one `quiet.sh run` window, fetch the raw lines and write the medians table.
#
#   bench/results/srtp-2026-12-15/tools/run.sh [rounds] [packets per case]
#   bench/results/srtp-2026-12-15/tools/run.sh clean
#
# Only run it with the lead's window: docs/rules.md rule 17, one session at a time on the bench
# host. Env: HOST (default root@192.168.1.3), KEY (~/.ssh/id_ed25519_llm51), DIR (/root/t22),
# ROUNDS (5), N (100000), CPU (2). `clean` removes DIR from the host.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RES=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
HOST=${HOST:-root@192.168.1.3}
KEY=${KEY:-$HOME/.ssh/id_ed25519_llm51}
DIR=${DIR:-/root/t22}
ROUNDS=${1:-${ROUNDS:-5}}
N=${2:-${N:-100000}}
CPU=${CPU:-2}
KH=/tmp/known_hosts_t22
SSH=(ssh -i "$KEY" -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$HOST")
RSH="ssh -i $KEY -o UserKnownHostsFile=$KH -o StrictHostKeyChecking=accept-new"
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD)
ON_HOST=$DIR/src/bench/results/srtp-2026-12-15/tools

if [ "${1:-}" = clean ]; then
  "${SSH[@]}" "rm -rf $DIR"
  echo "removed $DIR from $HOST"
  exit 0
fi

mkdir -p "$RES/raw"
echo "# local $HOST $COMMIT $(date -u +%FT%TZ)"
# Host facts before and after: disk free, load (the lead asked for df -h / beside the numbers).
"${SSH[@]}" "df -h /; uptime; cat /proc/loadavg" >"$RES/raw/before.txt"
# 1. The worktree.
"${SSH[@]}" "mkdir -p $DIR/src"
rsync -az --delete -e "$RSH" \
  --exclude '/.git' --exclude '/target' --exclude '/.claude' \
  --exclude '/fuzz' --exclude '/book' --exclude '/api' \
  "$ROOT/" "$HOST:$DIR/src/"

# 2. Build both sides: one target dir, under the bench lock shared so a queued quiet.sh run goes
# first. libsrtp and its OpenSSL headers are built under $DIR too.
"${SSH[@]}" "DIR=$DIR bash $ON_HOST/on-host-build.sh"

# 3. The rounds, in one quiet window.
"${SSH[@]}" "COMMIT=$COMMIT DIR=$DIR ROUNDS=$ROUNDS N=$N CPU=$CPU \
  /root/akio-bench/quiet.sh run bash $ON_HOST/on-host.sh" 2>&1 | tee "$RES/raw/window.log"

# 4. Fetch the raw lines and the host facts; write the medians table.
rsync -az -e "$RSH" "$HOST:$DIR/raw/" "$RES/raw/"
"${SSH[@]}" "uname -sr; nproc; grep -m1 'model name' /proc/cpuinfo; cat /proc/loadavg; df -h / | tail -1" \
  >"$RES/raw/env.txt"
"${SSH[@]}" "df -h /; uptime; cat /proc/loadavg" >"$RES/raw/after.txt"
"$HERE/medians.py" "$RES/raw/akio.log" "$RES/raw/libsrtp.log" | tee "$RES/raw/summary.md"
echo "# host build kept at $DIR for a rerun; remove it with $HERE/run.sh clean"
